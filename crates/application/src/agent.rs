//! The agent workflow (ADR 0021): a compact summary of the attack
//! surface, hypotheses an agent records, and test plans a person
//! approves before an agent may run them within a budget.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use krypton_domain::{
    Actor, AuditEvent, AuditOutcome, Confidence, Evidence, ExchangeId, Finding, FindingQuery,
    FindingStatus, Hypothesis, HypothesisStatus, JobLimits, JobStatus, PlanBudget, PlanRun,
    PlanStatus, PlanStep, Severity, Sighting, TestPlan,
};
use krypton_proxy::client::ClientOptions;
use regex::Regex;
use serde::Serialize;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::jobs::{MAX_LIMITS, StartedJob};
use crate::scanner::active::{FILE_PARAM, REDIRECT_PARAM, URL_PARAM};
use crate::service::{AppError, Krypton};
use crate::sitemap::SiteMapQuery;

type Result<T> = std::result::Result<T, AppError>;

/// Most steps in one plan.
const MAX_STEPS: usize = 10;
/// Longest an approval lasts.
const MAX_HOURS: u32 = 72;
/// Most endpoints the summary reads parameters for.
const MAX_ENDPOINTS: usize = 500;
/// Most endpoints the summary lists per host.
const MAX_LEADS: usize = 40;

static ID_PARAM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:id|uid|uuid|guid|.*_id|.*Id|account|user|order|invoice|doc)$")
        .expect("pattern")
});
static SENSITIVE_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)/(?:admin|internal|debug|config|manage|console|actuator|graphql|swagger|api-docs|openapi|upload|import|export|backup|reset|password|token|oauth|sso|webhook)",
    )
    .expect("pattern")
});

/// What has been seen of the applications in scope, kept small enough
/// for a model to read in one go.
#[derive(Debug, Clone, Serialize)]
pub struct SurfaceSummary {
    pub hosts: Vec<HostSurface>,
    pub findings: BTreeMap<String, u64>,
    pub open_findings: u64,
    pub roles: Vec<String>,
    pub hypotheses: BTreeMap<String, u64>,
    pub plans: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostSurface {
    pub origin: String,
    pub endpoints: u64,
    pub methods: BTreeMap<String, u64>,
    /// Endpoints that answered 401 or 403 at least once.
    pub needs_auth: u64,
    /// Endpoints that answered 5xx at least once.
    pub server_errors: u64,
    /// Endpoints worth a closer look, and why.
    pub leads: Vec<Lead>,
    /// Leads not listed because of the cap.
    pub more_leads: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Lead {
    pub endpoint_id: u64,
    pub method: String,
    pub path: String,
    pub reasons: Vec<String>,
    pub params: Vec<String>,
}

/// How much of an approved plan is left.
#[derive(Debug, Clone, Serialize)]
pub struct PlanView {
    #[serde(flatten)]
    pub plan: TestPlan,
    pub used_requests: u64,
    pub remaining_requests: u64,
    pub expired: bool,
    /// Steps not yet run.
    pub pending_steps: Vec<usize>,
}

/// What an agent proposes; the rest is filled in.
#[derive(Debug, Clone)]
pub struct NewPlan {
    pub title: String,
    pub rationale: String,
    pub steps: Vec<PlanStep>,
    pub budget: PlanBudget,
}

/// What an agent records about a suspicion.
#[derive(Debug, Clone)]
pub struct NewHypothesis {
    pub title: String,
    pub class: String,
    pub host: String,
    pub location: String,
    pub reasoning: String,
    pub evidence: Vec<ExchangeId>,
}

fn refuse_agent(actor: &Actor, what: &str) -> Result<()> {
    if actor.is_agent() {
        return Err(AppError::NotPermitted(format!("only a person can {what}")));
    }
    Ok(())
}

fn bounded(name: &str, text: &str, max: usize) -> Result<String> {
    let text = text.trim();
    if text.is_empty() {
        return Err(AppError::Invalid(format!("{name} is empty")));
    }
    if text.chars().count() > max {
        return Err(AppError::Invalid(format!(
            "{name} is longer than {max} characters"
        )));
    }
    Ok(text.to_string())
}

fn check_budget(budget: &PlanBudget) -> Result<()> {
    let ok = budget.max_requests >= 1
        && budget.max_requests <= MAX_LIMITS.max_requests
        && budget.requests_per_second.is_finite()
        && budget.requests_per_second > 0.0
        && budget.requests_per_second <= MAX_LIMITS.requests_per_second
        && budget.concurrency >= 1
        && budget.concurrency <= MAX_LIMITS.concurrency
        && (1..=MAX_HOURS).contains(&budget.hours);
    if ok {
        Ok(())
    } else {
        Err(AppError::Invalid(format!(
            "a budget needs 1 to {} requests, more than 0 and at most {} per second, \
             1 to {} at once, and 1 to {MAX_HOURS} hours",
            MAX_LIMITS.max_requests, MAX_LIMITS.requests_per_second, MAX_LIMITS.concurrency
        )))
    }
}

/// Why an endpoint is worth a look, from its path, parameters and
/// statuses.
fn reasons(path: &str, params: &[String], statuses: &[(u16, u64)]) -> Vec<String> {
    let mut out = Vec::new();
    let named = |re: &Regex| -> Vec<&str> {
        params
            .iter()
            .map(String::as_str)
            .filter(|p| re.is_match(p))
            .collect()
    };
    let ids = named(&ID_PARAM);
    if !ids.is_empty() || path.contains("{n}") || path.contains("{uuid}") {
        out.push("object identifier: check access control across roles".into());
    }
    let urls = named(&URL_PARAM);
    if !urls.is_empty() {
        out.push(format!(
            "URL or host parameter ({}): server-side request forgery",
            urls.join(", ")
        ));
    }
    let redirects: Vec<&str> = named(&REDIRECT_PARAM)
        .into_iter()
        .filter(|p| !urls.contains(p))
        .collect();
    if !redirects.is_empty() {
        out.push(format!(
            "redirect parameter ({}): open redirect",
            redirects.join(", ")
        ));
    }
    let files = named(&FILE_PARAM);
    if !files.is_empty() {
        out.push(format!(
            "file parameter ({}): path traversal and file inclusion",
            files.join(", ")
        ));
    }
    if SENSITIVE_PATH.is_match(path) {
        out.push("sensitive function in the path".into());
    }
    if statuses.iter().any(|(s, _)| *s == 401 || *s == 403) {
        out.push("answered 401 or 403: check it without credentials and as other roles".into());
    }
    if statuses.iter().any(|(s, _)| *s >= 500) {
        out.push("answered with a server error".into());
    }
    out
}

impl Krypton {
    /// A compact view of what has been captured in scope: endpoints by
    /// host, the ones worth a closer look and why, and what has been
    /// found, suspected and planned so far.
    pub fn surface_summary(&self) -> Result<SurfaceSummary> {
        let endpoints = self.site_map(&SiteMapQuery {
            host: None,
            in_scope_only: true,
        })?;
        let mut hosts: BTreeMap<String, HostSurface> = BTreeMap::new();
        for (index, e) in endpoints.iter().enumerate() {
            let key = &e.endpoint.key;
            let origin = format!("{}://{}:{}", key.scheme, key.host, key.port);
            let host = hosts.entry(origin.clone()).or_insert_with(|| HostSurface {
                origin,
                endpoints: 0,
                methods: BTreeMap::new(),
                needs_auth: 0,
                server_errors: 0,
                leads: Vec::new(),
                more_leads: 0,
            });
            host.endpoints += 1;
            *host.methods.entry(key.method.clone()).or_default() += 1;
            let statuses = &e.endpoint.statuses;
            if statuses.iter().any(|(s, _)| *s == 401 || *s == 403) {
                host.needs_auth += 1;
            }
            if statuses.iter().any(|(s, _)| *s >= 500) {
                host.server_errors += 1;
            }
            let params = if e.endpoint.param_count > 0 && index < MAX_ENDPOINTS {
                self.site_map_endpoint(e.endpoint.id)?
                    .endpoint
                    .params
                    .into_iter()
                    .map(|p| p.name)
                    .collect()
            } else {
                Vec::new()
            };
            let why = reasons(&key.path, &params, statuses);
            if why.is_empty() {
                continue;
            }
            if host.leads.len() < MAX_LEADS {
                host.leads.push(Lead {
                    endpoint_id: e.endpoint.id,
                    method: key.method.clone(),
                    path: key.path.clone(),
                    reasons: why,
                    params,
                });
            } else {
                host.more_leads += 1;
            }
        }

        let store = self.store();
        let mut findings = BTreeMap::new();
        let mut open_findings = 0;
        for f in store.findings(&FindingQuery {
            limit: 10_000,
            ..Default::default()
        })? {
            *findings.entry(f.severity.to_string()).or_default() += 1;
            if f.status == FindingStatus::Open {
                open_findings += 1;
            }
        }
        let mut hypotheses = BTreeMap::new();
        for h in store.hypotheses()? {
            *hypotheses.entry(h.status.to_string()).or_default() += 1;
        }
        let mut plans = BTreeMap::new();
        for p in store.plans()? {
            *plans.entry(p.status.to_string()).or_default() += 1;
        }
        Ok(SurfaceSummary {
            hosts: hosts.into_values().collect(),
            findings,
            open_findings,
            roles: store
                .roles()?
                .into_iter()
                .map(|r| r.definition.name)
                .collect(),
            hypotheses,
            plans,
        })
    }

    // Plans ---------------------------------------------------------------

    /// Records a plan for a person to approve. Anyone may propose; nothing
    /// runs until it is approved.
    pub fn propose_plan(&self, actor: &Actor, new: NewPlan) -> Result<PlanView> {
        if matches!(actor, Actor::Plan { .. }) {
            return Err(AppError::NotPermitted(
                "a plan cannot propose another plan".into(),
            ));
        }
        let title = bounded("the title", &new.title, 200)?;
        let rationale = bounded("the rationale", &new.rationale, 4000)?;
        if new.steps.is_empty() || new.steps.len() > MAX_STEPS {
            return Err(AppError::Invalid(format!(
                "a plan has 1 to {MAX_STEPS} steps"
            )));
        }
        check_budget(&new.budget)?;
        for (n, step) in new.steps.iter().enumerate() {
            self.check_step(step)
                .map_err(|e| AppError::Invalid(format!("step {n}: {e}")))?;
        }
        let plan = TestPlan {
            id: Uuid::new_v4(),
            title,
            rationale,
            steps: new.steps,
            budget: new.budget,
            status: PlanStatus::Proposed,
            proposed_by: actor.to_string(),
            proposed_at: OffsetDateTime::now_utc(),
            decided_by: None,
            decided_at: None,
            expires_at: None,
            runs: Vec::new(),
        };
        self.store().save_plan(&plan)?;
        self.audit(
            AuditEvent::now(actor, "plan.propose", AuditOutcome::Allowed)
                .with_target(plan.id.to_string())
                .with_detail(format!(
                    "{}; {} steps, up to {} requests",
                    plan.title,
                    plan.steps.len(),
                    plan.budget.max_requests
                )),
        )?;
        self.plan_view(plan)
    }

    /// Checks what a step names exists and is in scope, so a person
    /// approves something that can run.
    fn check_step(&self, step: &PlanStep) -> Result<()> {
        let role = match step {
            PlanStep::Crawl { spec } => {
                if spec.seeds.is_empty() {
                    return Err(AppError::Invalid("a crawl needs a seed".into()));
                }
                let policy = self.scope()?;
                for seed in &spec.seeds {
                    if !policy.evaluate_url(seed).is_ok_and(|d| d.is_in_scope()) {
                        return Err(AppError::Invalid(format!("{seed} is not in scope")));
                    }
                }
                spec.role.clone()
            }
            PlanStep::Scan { spec } => {
                for check in &spec.checks {
                    if !Krypton::active_checks().contains(&check.as_str()) {
                        return Err(AppError::Invalid(format!("unknown check `{check}`")));
                    }
                }
                self.check_exchanges(&spec.exchanges)?;
                spec.role.clone()
            }
            PlanStep::Access { spec } => {
                self.check_exchanges(&spec.exchanges)?;
                for role in &spec.roles {
                    self.store()
                        .role(role)?
                        .ok_or_else(|| AppError::Invalid(format!("no role called `{role}`")))?;
                }
                None
            }
        };
        if let Some(role) = role {
            self.store()
                .role(&role)?
                .ok_or_else(|| AppError::Invalid(format!("no role called `{role}`")))?;
        }
        Ok(())
    }

    fn check_exchanges(&self, ids: &[ExchangeId]) -> Result<()> {
        if ids.is_empty() {
            return Err(AppError::Invalid("no exchanges given".into()));
        }
        for id in ids {
            let record = self.exchange(*id)?;
            if !record.in_scope {
                return Err(AppError::Invalid(format!("exchange {id} was not in scope")));
            }
        }
        Ok(())
    }

    /// A person approves or rejects a proposed plan. Agents cannot.
    pub fn decide_plan(&self, actor: &Actor, id: Uuid, approve: bool) -> Result<PlanView> {
        refuse_agent(actor, "approve or reject a test plan")?;
        let mut plan = self.plan_record(id)?;
        if plan.status != PlanStatus::Proposed {
            return Err(AppError::Invalid(format!(
                "plan {id} is already {}",
                plan.status
            )));
        }
        let now = OffsetDateTime::now_utc();
        plan.status = if approve {
            PlanStatus::Approved
        } else {
            PlanStatus::Rejected
        };
        plan.decided_by = Some(actor.to_string());
        plan.decided_at = Some(now);
        if approve {
            plan.expires_at = Some(now + Duration::hours(i64::from(plan.budget.hours)));
        }
        self.store().save_plan(&plan)?;
        let action = if approve {
            "plan.approve"
        } else {
            "plan.reject"
        };
        self.audit(
            AuditEvent::now(actor, action, AuditOutcome::Allowed)
                .with_target(id.to_string())
                .with_detail(plan.title.clone()),
        )?;
        self.plan_view(plan)
    }

    fn plan_record(&self, id: Uuid) -> Result<TestPlan> {
        self.store()
            .plan(id)?
            .ok_or_else(|| AppError::NotFound(format!("no test plan with id {id}")))
    }

    fn plan_view(&self, plan: TestPlan) -> Result<PlanView> {
        let mut used = 0;
        for run in &plan.runs {
            if let Some(job) = self.store().job(run.job)? {
                used += job.done;
            }
        }
        let expired = plan
            .expires_at
            .is_some_and(|at| at <= OffsetDateTime::now_utc());
        let pending_steps = (0..plan.steps.len())
            .filter(|n| !plan.runs.iter().any(|r| r.step == *n))
            .collect();
        Ok(PlanView {
            used_requests: used,
            remaining_requests: plan.budget.max_requests.saturating_sub(used),
            expired,
            pending_steps,
            plan,
        })
    }

    pub fn plan(&self, id: Uuid) -> Result<PlanView> {
        let plan = self.plan_record(id)?;
        self.plan_view(plan)
    }

    /// Every plan, newest first.
    pub fn plans(&self) -> Result<Vec<PlanView>> {
        self.store()
            .plans()?
            .into_iter()
            .map(|p| self.plan_view(p))
            .collect()
    }

    /// Starts one step of an approved plan as a job, within what is left
    /// of the budget. The job runs as the plan, not as the caller, so the
    /// audit log ties every request to the approval. One step runs at a
    /// time, and each step runs once.
    pub fn run_plan_step(
        &self,
        actor: &Actor,
        id: Uuid,
        step: usize,
        options: ClientOptions,
    ) -> Result<StartedJob> {
        let refuse = |reason: String| -> Result<StartedJob> {
            self.audit(
                AuditEvent::now(actor, "plan.run_step", AuditOutcome::Denied)
                    .with_target(id.to_string())
                    .with_detail(reason.clone()),
            )?;
            Err(AppError::NotPermitted(reason))
        };
        if matches!(actor, Actor::Plan { .. }) {
            return refuse("a plan cannot start another step itself".into());
        }
        let view = self.plan(id)?;
        let mut plan = view.plan.clone();
        if plan.status != PlanStatus::Approved {
            return refuse(format!("plan {id} is {}, not approved", plan.status));
        }
        if view.expired {
            return refuse(format!("the approval of plan {id} has expired"));
        }
        let Some(spec) = plan.steps.get(step).cloned() else {
            return Err(AppError::Invalid(format!(
                "plan {id} has no step {step}; steps are numbered from 0"
            )));
        };
        if plan.runs.iter().any(|r| r.step == step) {
            return refuse(format!("step {step} of plan {id} has already run"));
        }
        for run in &plan.runs {
            if let Some(job) = self.store().job(run.job)?
                && matches!(job.status, JobStatus::Running | JobStatus::Paused)
            {
                return refuse(format!(
                    "step {} is still running as job {}; one step runs at a time",
                    run.step, run.job
                ));
            }
        }
        if view.remaining_requests == 0 {
            return refuse(format!("plan {id} has spent its budget"));
        }
        let client = match actor {
            Actor::Mcp(name) => name.clone(),
            _ => None,
        };
        let as_plan = Actor::Plan { plan: id, client };
        let limits = JobLimits {
            requests_per_second: plan.budget.requests_per_second,
            concurrency: plan.budget.concurrency,
            max_requests: view.remaining_requests,
        };
        let name = format!("plan \"{}\", step {step}", plan.title);
        let job = match &spec {
            PlanStep::Crawl { spec } => self.start_crawl(&as_plan, &name, spec, limits, options),
            PlanStep::Scan { spec } => self.start_scan(&as_plan, &name, spec, limits, options),
            PlanStep::Access { spec } => {
                self.start_access_test(&as_plan, &name, spec, limits, options)
            }
        }?;
        plan.runs.push(PlanRun {
            step,
            job: job.id(),
        });
        self.store().save_plan(&plan)?;
        self.audit(
            AuditEvent::now(actor, "plan.run_step", AuditOutcome::Allowed)
                .with_target(id.to_string())
                .with_detail(format!(
                    "step {step} ({}) as job {}, up to {} requests",
                    spec.kind(),
                    job.id(),
                    limits.max_requests
                )),
        )?;
        Ok(job)
    }

    // Hypotheses ----------------------------------------------------------

    pub fn record_hypothesis(&self, actor: &Actor, new: NewHypothesis) -> Result<Hypothesis> {
        let title = bounded("the title", &new.title, 200)?;
        let class = bounded("the class", &new.class, 40)?.to_ascii_lowercase();
        let reasoning = bounded("the reasoning", &new.reasoning, 4000)?;
        let host = new.host.trim().to_ascii_lowercase();
        let location = new.location.trim().to_string();
        if new.evidence.len() > 20 {
            return Err(AppError::Invalid("at most 20 evidence exchanges".into()));
        }
        for id in &new.evidence {
            self.exchange(*id)?;
        }
        let now = OffsetDateTime::now_utc();
        let hypothesis = Hypothesis {
            id: Uuid::new_v4(),
            title,
            class,
            host,
            location,
            reasoning,
            status: HypothesisStatus::Open,
            evidence: new.evidence,
            notes: Vec::new(),
            author: actor.to_string(),
            created_at: now,
            updated_at: now,
            finding: None,
        };
        self.store().save_hypothesis(&hypothesis)?;
        self.audit(
            AuditEvent::now(actor, "hypothesis.record", AuditOutcome::Allowed)
                .with_target(hypothesis.id.to_string())
                .with_detail(hypothesis.title.clone()),
        )?;
        Ok(hypothesis)
    }

    /// Moves a hypothesis along, adds evidence or a note. Promoting it to
    /// a finding is kept for a person ([`Krypton::promote_hypothesis`]).
    pub fn update_hypothesis(
        &self,
        actor: &Actor,
        id: Uuid,
        status: Option<HypothesisStatus>,
        evidence: Vec<ExchangeId>,
        note: Option<String>,
    ) -> Result<Hypothesis> {
        let mut h = self.hypothesis(id)?;
        if h.status == HypothesisStatus::Promoted {
            return Err(AppError::Invalid(format!(
                "hypothesis {id} is already a finding"
            )));
        }
        if status == Some(HypothesisStatus::Promoted) {
            return Err(AppError::NotPermitted(
                "only a person can make a hypothesis a finding".into(),
            ));
        }
        if h.evidence.len() + evidence.len() > 20 || h.notes.len() >= 50 {
            return Err(AppError::Invalid(
                "a hypothesis keeps at most 20 evidence exchanges and 50 notes".into(),
            ));
        }
        for e in &evidence {
            self.exchange(*e)?;
            if !h.evidence.contains(e) {
                h.evidence.push(*e);
            }
        }
        if let Some(note) = note {
            h.notes
                .push(format!("{actor}: {}", bounded("the note", &note, 2000)?));
        }
        if let Some(status) = status {
            h.status = status;
        }
        h.updated_at = OffsetDateTime::now_utc();
        self.store().save_hypothesis(&h)?;
        self.audit(
            AuditEvent::now(actor, "hypothesis.update", AuditOutcome::Allowed)
                .with_target(id.to_string())
                .with_detail(h.status.to_string()),
        )?;
        Ok(h)
    }

    pub fn hypothesis(&self, id: Uuid) -> Result<Hypothesis> {
        self.store()
            .hypothesis(id)?
            .ok_or_else(|| AppError::NotFound(format!("no hypothesis with id {id}")))
    }

    /// Every hypothesis, newest first.
    pub fn hypotheses(&self) -> Result<Vec<Hypothesis>> {
        Ok(self.store().hypotheses()?)
    }

    /// A person who has checked a hypothesis makes it a confirmed finding.
    pub fn promote_hypothesis(
        &self,
        actor: &Actor,
        id: Uuid,
        severity: Severity,
    ) -> Result<Finding> {
        refuse_agent(actor, "make a hypothesis a finding")?;
        let mut h = self.hypothesis(id)?;
        if h.status == HypothesisStatus::Promoted {
            return Err(AppError::Invalid(format!(
                "hypothesis {id} is already a finding"
            )));
        }
        let mut description = h.reasoning.clone();
        for note in &h.notes {
            description.push_str("\n\n");
            description.push_str(note);
        }
        let mut evidence: Vec<Evidence> = h
            .evidence
            .iter()
            .take(5)
            .map(|e| Evidence {
                exchange: Some(*e),
                part: "request".into(),
                snippet: format!("exchange {e}"),
            })
            .collect();
        if evidence.is_empty() {
            evidence.push(Evidence {
                exchange: None,
                part: "note".into(),
                snippet: "Confirmed by hand; no exchange attached.".into(),
            });
        }
        let sighting = Sighting {
            check: format!("manual:{}", h.class),
            title: h.title.clone(),
            severity,
            confidence: Confidence::Certain,
            host: h.host.clone(),
            location: if h.location.is_empty() {
                "*".into()
            } else {
                h.location.clone()
            },
            detail: id.to_string(),
            description,
            remediation: String::new(),
            reproduction: vec![format!(
                "Proposed by {} as a hypothesis and confirmed by {actor}; see the evidence \
                 exchanges.",
                h.author
            )],
            evidence,
        };
        let store = self.store();
        let (finding, _) = store.record_finding(&sighting)?;
        store.set_finding_status(finding, FindingStatus::Confirmed)?;
        h.status = HypothesisStatus::Promoted;
        h.finding = Some(finding);
        h.updated_at = OffsetDateTime::now_utc();
        store.save_hypothesis(&h)?;
        self.audit(
            AuditEvent::now(actor, "hypothesis.promote", AuditOutcome::Allowed)
                .with_target(id.to_string())
                .with_detail(format!("finding {finding}, {severity}")),
        )?;
        self.finding(finding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leads_name_their_reasons() {
        let found = reasons(
            "/api/users/{n}/avatar",
            &["url".into(), "q".into()],
            &[(200, 3), (403, 1)],
        );
        assert!(found.iter().any(|r| r.starts_with("object identifier")));
        assert!(found.iter().any(|r| r.contains("(url)")));
        assert!(found.iter().any(|r| r.contains("401 or 403")));
        assert!(reasons("/about", &[], &[(200, 1)]).is_empty());
        assert!(!reasons("/admin/users", &[], &[(200, 1)]).is_empty());
    }

    #[test]
    fn budgets_stay_inside_the_engine_limits() {
        let ok = PlanBudget {
            max_requests: 1000,
            requests_per_second: 5.0,
            concurrency: 2,
            hours: 4,
        };
        assert!(check_budget(&ok).is_ok());
        assert!(check_budget(&PlanBudget { hours: 0, ..ok }).is_err());
        assert!(check_budget(&PlanBudget { hours: 100, ..ok }).is_err());
        assert!(
            check_budget(&PlanBudget {
                requests_per_second: 500.0,
                ..ok
            })
            .is_err()
        );
        assert!(
            check_budget(&PlanBudget {
                max_requests: 0,
                ..ok
            })
            .is_err()
        );
    }
}
