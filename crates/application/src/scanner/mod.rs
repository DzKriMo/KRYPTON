//! The scanner (ADR 0018). Passive checks read in-scope traffic as it is
//! recorded; what they see is merged into findings.

mod passive;

use krypton_domain::{
    Actor, AuditEvent, AuditOutcome, Finding, FindingQuery, FindingStatus, TrafficQuery,
};
use krypton_storage::Store;
use serde::Serialize;
use tracing::warn;
use uuid::Uuid;

use crate::service::{AppError, Krypton};
use crate::sitemap::ExchangeView;

type Result<T> = std::result::Result<T, AppError>;

/// Runs the passive checks over one in-scope exchange and records what
/// they see. Returns how many new findings it made. Failures are logged;
/// the exchange itself is already stored.
pub(crate) fn passive(store: &Store, view: &ExchangeView<'_>) -> u64 {
    let mut new = 0;
    for sighting in passive::check(view) {
        match store.record_finding(&sighting) {
            Ok((_, true)) => new += 1,
            Ok(_) => {}
            Err(e) => warn!(url = view.url, "could not record a finding: {e}"),
        }
    }
    new
}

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
        if matches!(actor, Actor::Mcp(_)) {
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
