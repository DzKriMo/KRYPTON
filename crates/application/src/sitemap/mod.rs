//! The site map (ADR 0007): endpoints derived from history, kept up to
//! date as exchanges are stored and read with scope evaluated against the
//! current policy.

mod extract;

use krypton_domain::{
    Actor, AuditEvent, AuditOutcome, EndpointDetail, EndpointSummary, ExchangeRecord,
};
use krypton_scope::ScopePolicy;
use krypton_storage::{Store, StoreError};
use serde::Serialize;
use tracing::warn;

use crate::service::{AppError, Krypton};

pub(crate) use extract::{ExchangeView, dechunk, header_values, path_template, split_message};

/// Version of the rules in `extract`. Raising it rebuilds every project's
/// index the next time it is opened.
const SITE_MAP_VERSION: &str = "1";
const SITE_MAP_SETTING: &str = "sitemap.version";
/// Exchanges read per step while rebuilding.
const REBUILD_BATCH: u32 = 200;

/// Adds one stored exchange to the index. Failures are logged and do not
/// affect the exchange itself, which is already stored.
pub(crate) fn index(store: &Store, view: &ExchangeView<'_>) {
    if let Some(observation) = extract::observe(view)
        && let Err(e) = store.record_observation(&observation)
    {
        warn!(
            url = view.url,
            "could not add exchange to the site map: {e}"
        );
    }
}

/// Which endpoints to list.
#[derive(Debug, Clone, Default)]
pub struct SiteMapQuery {
    /// Exact host name.
    pub host: Option<String>,
    pub in_scope_only: bool,
}

/// An endpoint with its scope under the current policy.
#[derive(Debug, Clone, Serialize)]
pub struct SiteMapEndpoint {
    #[serde(flatten)]
    pub endpoint: EndpointSummary,
    pub in_scope: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SiteMapEndpointDetail {
    #[serde(flatten)]
    pub endpoint: EndpointDetail,
    pub in_scope: bool,
    /// Why the endpoint's most recent URL is in or out of scope.
    pub scope_explanation: String,
}

fn in_scope(policy: &ScopePolicy, url: &str) -> bool {
    policy.evaluate_url(url).is_ok_and(|d| d.is_in_scope())
}

impl Krypton {
    /// Endpoints ordered by origin, path and method.
    pub fn site_map(&self, query: &SiteMapQuery) -> Result<Vec<SiteMapEndpoint>, AppError> {
        let policy = self.scope()?;
        Ok(self
            .store()
            .endpoints(query.host.as_deref())?
            .into_iter()
            .map(|endpoint| SiteMapEndpoint {
                in_scope: in_scope(&policy, &endpoint.last_url),
                endpoint,
            })
            .filter(|e| e.in_scope || !query.in_scope_only)
            .collect())
    }

    pub fn site_map_endpoint(&self, id: u64) -> Result<SiteMapEndpointDetail, AppError> {
        let endpoint = self
            .store()
            .endpoint(id)?
            .ok_or_else(|| AppError::NotFound(format!("no endpoint with id {id}")))?;
        let decision = self.scope()?.evaluate_url(&endpoint.summary.last_url)?;
        Ok(SiteMapEndpointDetail {
            in_scope: decision.is_in_scope(),
            scope_explanation: decision.explanation,
            endpoint,
        })
    }

    /// Rebuilds the index from history. Returns how many exchanges were
    /// read.
    pub fn rebuild_site_map(&self, actor: &Actor) -> Result<u64, AppError> {
        let count = self.reindex()?;
        self.audit(
            AuditEvent::now(actor, "sitemap.rebuild", AuditOutcome::Allowed)
                .with_detail(format!("{count} exchanges indexed")),
        )?;
        Ok(count)
    }

    /// Rebuilds the index if it was built by other rules, or never built.
    pub(crate) fn ensure_site_map(&self) -> Result<(), AppError> {
        if self.store().setting(SITE_MAP_SETTING)?.as_deref() != Some(SITE_MAP_VERSION) {
            self.reindex()?;
        }
        Ok(())
    }

    /// Marks a new, empty project's index as current.
    pub(crate) fn mark_site_map_current(&self) -> Result<(), AppError> {
        Ok(self
            .store()
            .set_setting(SITE_MAP_SETTING, SITE_MAP_VERSION)?)
    }

    pub(crate) fn reindex(&self) -> Result<u64, AppError> {
        let store = self.store();
        store.clear_endpoints()?;
        let mut after = 0;
        let mut count = 0;
        loop {
            let batch = store.exchange_ids_after(after, REBUILD_BATCH)?;
            let Some(&(last, _)) = batch.last() else {
                break;
            };
            for (_, id) in batch {
                let Some(record) = store.exchange(id)? else {
                    continue;
                };
                // One unreadable message should not stop the rebuild.
                match index_stored(store, &record) {
                    Ok(()) => count += 1,
                    Err(e) => warn!(%id, "could not read exchange for the site map: {e}"),
                }
            }
            after = last;
        }
        self.mark_site_map_current()?;
        Ok(count)
    }
}

/// Indexes an exchange from history, reading its messages back.
fn index_stored(store: &Store, record: &ExchangeRecord) -> Result<(), StoreError> {
    let request = store.blob(record.request_blob)?;
    let response = record.response_blob.map(|b| store.blob(b)).transpose()?;
    index(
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
    Ok(())
}
