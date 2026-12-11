//! The scanner (ADR 0018). Passive checks read in-scope traffic as it is
//! recorded; what they see is merged into findings.

pub(crate) mod active;
mod callbacks;
mod passive;

pub use callbacks::CallbackPoll;
pub(crate) use passive::response_text;

use std::collections::HashSet;
use std::time::Duration;

use krypton_domain::{
    Actor, AuditEvent, AuditOutcome, Finding, FindingQuery, FindingStatus, JobLimits, ScanSpec,
    Source, TrafficQuery,
};
use krypton_proxy::client::ClientOptions;
use krypton_storage::Store;
use serde::Serialize;
use tracing::warn;
use uuid::Uuid;

use crate::jobs::{JobPlan, JobWork, Settle, StartedJob};
use crate::plugins::PluginHost;
use crate::service::{AppError, Krypton};
use crate::sitemap::ExchangeView;

type Result<T> = std::result::Result<T, AppError>;

/// Runs the passive checks over one in-scope exchange and records what
/// they see. Returns how many new findings it made. Failures are logged;
/// the exchange itself is already stored.
pub(crate) fn passive(store: &Store, plugins: &PluginHost, view: &ExchangeView<'_>) -> u64 {
    let mut new = 0;
    let mut sightings = passive::check(view);
    sightings.extend(plugins.check(view));
    for sighting in sightings {
        match store.record_finding(&sighting) {
            Ok((_, true)) => new += 1,
            Ok(_) => {}
            Err(e) => warn!(url = view.url, "could not record a finding: {e}"),
        }
    }
    new
}

/// Methods that should not change anything on the server.
const SAFE_METHODS: &[&str] = &["GET", "HEAD", "OPTIONS"];

/// What a pass over history did.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct PassiveScan {
    pub exchanges: u64,
    pub new_findings: u64,
}

impl Krypton {
    pub fn findings(&self, query: &FindingQuery) -> Result<Vec<Finding>> {
        Ok(self.store().findings(query)?)
    }

    pub fn finding(&self, id: Uuid) -> Result<Finding> {
        self.store()
            .finding(id)?
            .ok_or_else(|| AppError::NotFound(format!("no finding with id {id}")))
    }

    /// Records what a person decided about a finding. MCP clients cannot.
    pub fn mark_finding(&self, actor: &Actor, id: Uuid, status: FindingStatus) -> Result<Finding> {
        if actor.is_agent() {
            return Err(AppError::NotPermitted(
                "only a person can decide what a finding is".into(),
            ));
        }
        if !self.store().set_finding_status(id, status)? {
            return Err(AppError::NotFound(format!("no finding with id {id}")));
        }
        self.audit(
            AuditEvent::now(actor, "finding.mark", AuditOutcome::Allowed)
                .with_target(id.to_string())
                .with_detail(status.to_string()),
        )?;
        self.finding(id)
    }

    /// The ids of the active checks that need a callback server.
    pub fn blind_checks() -> &'static [&'static str] {
        active::BLIND
    }

    /// The ids of the active checks.
    pub fn active_checks() -> &'static [&'static str] {
        active::CHECKS
    }

    /// Checks an active scan and records it as a job. Run it with
    /// [`StartedJob::run`]. Findings are recorded as checks confirm them.
    pub fn start_scan(
        &self,
        actor: &Actor,
        name: &str,
        spec: &ScanSpec,
        limits: JobLimits,
        options: ClientOptions,
    ) -> Result<StartedJob> {
        if matches!(actor, Actor::Mcp(_)) {
            return Err(AppError::NotPermitted(
                "MCP clients cannot start active scans".into(),
            ));
        }
        if let Some(role) = &spec.role {
            self.role(actor, role)?;
        }
        let mut checks: HashSet<&'static str> = HashSet::new();
        if spec.checks.is_empty() {
            checks.extend(active::CHECKS);
        }
        for wanted in &spec.checks {
            let check = active::CHECKS
                .iter()
                .find(|c| **c == wanted.as_str())
                .ok_or_else(|| {
                    AppError::Invalid(format!(
                        "unknown check `{wanted}`; known: {}",
                        active::CHECKS.join(", ")
                    ))
                })?;
            checks.insert(check);
        }
        let store = self.store();
        let config = store.callback_config()?;
        if config.is_none() {
            if let Some(blind) = spec
                .checks
                .iter()
                .find(|c| active::BLIND.contains(&c.as_str()))
            {
                return Err(AppError::Invalid(format!(
                    "`{blind}` needs a callback server; set one first (krypton oast set)"
                )));
            }
        }
        let mut work = active::ScanWork::new(
            self.shared_store(),
            spec.role.clone(),
            config.as_ref().map(callbacks::CallbackTarget::new),
        );
        let settle = config.as_ref().map(|c| Settle {
            wait: Duration::from_secs(c.wait_seconds),
            sent: work.blind_counter(),
        });
        let (mut requests, mut points) = (0usize, 0usize);
        for id in &spec.exchanges {
            let record = self.exchange(*id)?;
            let method = record.method.to_ascii_uppercase();
            if method == "CONNECT" || record.request_truncated {
                continue;
            }
            let request = store.blob(record.request_blob)?;
            if !spec.include_unsafe
                && !SAFE_METHODS.contains(&method.as_str())
                && !crate::graphql::is_graphql_read(&request)
            {
                continue;
            }
            let response = record.response_blob.map(|b| store.blob(b)).transpose()?;
            let found = work.add(
                record.id,
                &record.url,
                &method,
                request,
                response.as_deref(),
                &checks,
            );
            if found > 0 {
                requests += 1;
                points += found;
            }
        }
        if work.total() == 0 {
            return Err(AppError::Invalid(
                "none of the requests has a parameter to test; methods that change data are skipped unless unsafe methods are included"
                    .into(),
            ));
        }
        let name = if name.trim().is_empty() {
            format!("scan of {requests} requests, {points} parameters")
        } else {
            name.trim().to_string()
        };
        let plan = JobPlan {
            kind: "scan",
            name,
            source: Source::Scanner,
            target: format!("{requests} requests"),
            spec: serde_json::to_string(spec).map_err(|e| AppError::Invalid(e.to_string()))?,
            work: Box::new(work),
            settle,
        };
        self.start_job(actor, plan, limits, options)
    }

    /// The spec a scan was started with.
    pub fn scan_spec(&self, id: Uuid) -> Result<ScanSpec> {
        let job = self.job(id)?;
        if job.kind != "scan" {
            return Err(AppError::Invalid(format!("job {id} is not a scan")));
        }
        let spec = self
            .store()
            .job_spec(id)?
            .ok_or_else(|| AppError::NotFound(format!("no job with id {id}")))?;
        serde_json::from_str(&spec).map_err(|e| AppError::Invalid(format!("stored spec: {e}")))
    }

    /// Runs the passive checks over every in-scope exchange in history,
    /// for traffic recorded before the checks existed or changed.
    pub fn scan_history(&self, actor: &Actor) -> Result<PassiveScan> {
        let store = self.store();
        let mut scan = PassiveScan {
            exchanges: 0,
            new_findings: 0,
        };
        let mut offset = 0;
        loop {
            let page = store.search_exchanges(&TrafficQuery {
                in_scope_only: true,
                limit: 500,
                offset,
                ..Default::default()
            })?;
            if page.is_empty() {
                break;
            }
            offset += 500;
            for record in page {
                let request = store.blob(record.request_blob)?;
                let response = record.response_blob.map(|b| store.blob(b)).transpose()?;
                scan.exchanges += 1;
                scan.new_findings += passive(
                    store,
                    self.plugin_host(),
                    &ExchangeView {
                        exchange: record.id,
                        method: &record.method,
                        url: &record.url,
                        at: record.started_at,
                        status: record.status_code,
                        request: &request,
                        response: response.as_deref(),
                    },
                );
            }
        }
        self.audit(
            AuditEvent::now(actor, "scan.passive", AuditOutcome::Allowed).with_detail(format!(
                "{} exchanges, {} new findings",
                scan.exchanges, scan.new_findings
            )),
        )?;
        Ok(scan)
    }
}
