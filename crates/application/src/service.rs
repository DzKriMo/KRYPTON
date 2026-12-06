use std::path::{Path, PathBuf};
use std::sync::Arc;

use krypton_domain::{
    Actor, AuditEvent, AuditOutcome, ExchangeId, ExchangeRecord, ProjectInfo, Source, TrafficQuery,
};
use krypton_http_model::redact_headers;
use krypton_proxy::{CaptureSink, InterceptPolicy};
use krypton_scope::{Decision, RuleError, ScopePolicy, ScopeRule, TargetError};
use krypton_storage::{Store, StoreError};
use serde::Serialize;
use thiserror::Error;
use uuid::Uuid;

use crate::capture::ProxyRecorder;
use crate::intercept::{InterceptMode, ScopeInterception};
use crate::plugins::PluginHost;

/// Headers whose values are hidden unless the caller explicitly asks to
/// see them.
pub const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
];

/// Largest page any traffic query returns.
const MAX_PAGE: u32 = 500;

#[derive(Debug, Error)]
pub enum AppError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Rule(#[from] RuleError),
    #[error(transparent)]
    Target(#[from] TargetError),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Invalid(String),
    #[error("not permitted: {0}")]
    NotPermitted(String),
    #[error("out of scope: {}", .0.explanation)]
    OutOfScope(Decision),
}

type Result<T> = std::result::Result<T, AppError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MessagePart {
    /// What was sent upstream.
    Request,
    /// What the client got.
    Response,
    /// What the client sent, for requests changed before forwarding
    /// (edited while held, rewritten by rules). `None` otherwise.
    OriginalRequest,
    /// What the server sent, for responses changed by rules. `None`
    /// otherwise.
    OriginalResponse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Redaction {
    /// Replace the values of [`SENSITIVE_HEADERS`].
    Redact,
    /// Return stored bytes unchanged. Audited.
    Reveal,
}

/// A stored message ready to show to a user or client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageView {
    pub bytes: Vec<u8>,
    /// Size of the message on the wire.
    pub total_len: u64,
    /// True if the proxy stored only the first part of the message.
    pub truncated: bool,
    pub redacted_headers: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Overview {
    pub project: ProjectInfo,
    pub path: PathBuf,
    pub scope_version: u64,
    pub scope_rules: usize,
    pub exchanges: u64,
    pub in_scope_exchanges: u64,
}

/// An open project and the operations available on it.
#[derive(Clone)]
pub struct Krypton {
    store: Arc<Store>,
    /// Held while a role logs in, so parallel sends log in once.
    logins: Arc<tokio::sync::Mutex<()>>,
    plugins: Arc<PluginHost>,
}

impl Krypton {
    pub fn init(dir: &Path, name: &str, actor: &Actor) -> Result<Self> {
        let store = Arc::new(Store::create(dir, name)?);
        let app = Self {
            plugins: Arc::new(PluginHost::new(Arc::clone(&store))),
            store,
            logins: Arc::default(),
        };
        app.mark_site_map_current()?;
        app.audit(
            AuditEvent::now(actor, "project.create", AuditOutcome::Allowed)
                .with_target(name.to_string()),
        )?;
        Ok(app)
    }

    /// Opens a project. If the site map index is missing or was built by
    /// older rules, it is rebuilt from history first (ADR 0007).
    pub fn open(dir: &Path) -> Result<Self> {
        let store = Arc::new(Store::open(dir)?);
        let app = Self {
            plugins: Arc::new(PluginHost::new(Arc::clone(&store))),
            store,
            logins: Arc::default(),
        };
        app.ensure_site_map()?;
        Ok(app)
    }

    pub(crate) fn store(&self) -> &Store {
        &self.store
    }

    /// The store, shared, for work that outlives a borrow of `self`.
    pub(crate) fn shared_store(&self) -> Arc<Store> {
        Arc::clone(&self.store)
    }

    pub(crate) fn login_lock(&self) -> &tokio::sync::Mutex<()> {
        &self.logins
    }

    pub(crate) fn plugin_host(&self) -> &PluginHost {
        &self.plugins
    }

    pub(crate) fn store_arc(&self) -> Arc<Store> {
        Arc::clone(&self.store)
    }

    pub fn project(&self) -> Result<ProjectInfo> {
        Ok(self.store.project()?)
    }

    pub fn overview(&self) -> Result<Overview> {
        let policy = self.store.scope_policy()?;
        let (exchanges, in_scope_exchanges) = self.store.exchange_counts()?;
        Ok(Overview {
            project: self.store.project()?,
            path: self.store.root().to_path_buf(),
            scope_version: policy.version(),
            scope_rules: policy.rules().len(),
            exchanges,
            in_scope_exchanges,
        })
    }

    // Scope ---------------------------------------------------------------

    pub fn scope(&self) -> Result<ScopePolicy> {
        Ok(self.store.scope_policy()?)
    }

    /// Adds a rule and returns the new policy version.
    pub fn add_scope_rule(&self, actor: &Actor, rule: ScopeRule) -> Result<u64> {
        let version = self.store.add_scope_rule(&rule)?;
        self.audit(
            AuditEvent::now(actor, "scope.add", AuditOutcome::Allowed)
                .with_target(rule.id.to_string())
                .with_detail(format!("{rule}; policy version {version}")),
        )?;
        Ok(version)
    }

    /// Removes a rule and returns the new policy version.
    pub fn remove_scope_rule(&self, actor: &Actor, id: Uuid) -> Result<u64> {
        let version = self
            .store
            .remove_scope_rule(id)?
            .ok_or_else(|| AppError::NotFound(format!("no scope rule with id {id}")))?;
        self.audit(
            AuditEvent::now(actor, "scope.remove", AuditOutcome::Allowed)
                .with_target(id.to_string())
                .with_detail(format!("policy version {version}")),
        )?;
        Ok(version)
    }

    pub fn check_target(&self, url: &str) -> Result<Decision> {
        Ok(self.store.scope_policy()?.evaluate_url(url)?)
    }

    pub fn check_redirect(&self, from: &str, location: &str) -> Result<Decision> {
        Ok(self
            .store
            .scope_policy()?
            .evaluate_redirect(from, location)?)
    }

    // Traffic -------------------------------------------------------------

    /// Newest first. Limits are clamped to `1..=500`; 0 means 50.
    pub fn search_traffic(&self, query: &TrafficQuery) -> Result<Vec<ExchangeRecord>> {
        let query = TrafficQuery {
            limit: match query.limit {
                0 => 50,
                n => n.min(MAX_PAGE),
            },
            ..query.clone()
        };
        Ok(self.store.search_exchanges(&query)?)
    }

    pub fn exchange(&self, id: ExchangeId) -> Result<ExchangeRecord> {
        self.store
            .exchange(id)?
            .ok_or_else(|| AppError::NotFound(format!("no exchange with id {id}")))
    }

    /// Loads one side of an exchange. Returns `None` for a response that
    /// was never received.
    pub fn message(
        &self,
        actor: &Actor,
        id: ExchangeId,
        part: MessagePart,
        redaction: Redaction,
    ) -> Result<Option<MessageView>> {
        let record = self.exchange(id)?;
        let (blob, total_len, truncated) = match part {
            MessagePart::Request => (
                Some(record.request_blob),
                record.request_size,
                record.request_truncated,
            ),
            MessagePart::Response => (
                record.response_blob,
                record.response_size.unwrap_or(0),
                record.response_truncated,
            ),
            MessagePart::OriginalRequest => (
                record.original_request_blob,
                record.original_request_size.unwrap_or(0),
                false,
            ),
            MessagePart::OriginalResponse => (
                record.original_response_blob,
                record.original_response_size.unwrap_or(0),
                false,
            ),
        };
        let Some(blob) = blob else {
            return Ok(None);
        };
        let stored = self.store.blob(blob)?;
        let (bytes, redacted_headers) = match redaction {
            Redaction::Redact => redact_headers(&stored, SENSITIVE_HEADERS),
            Redaction::Reveal => {
                self.audit(
                    AuditEvent::now(actor, "traffic.reveal", AuditOutcome::Allowed)
                        .with_target(id.to_string()),
                )?;
                (stored, 0)
            }
        };
        Ok(Some(MessageView {
            bytes,
            total_len,
            truncated,
            redacted_headers,
        }))
    }

    /// A sink that stores what the proxy captures in this project.
    pub fn capture_sink(&self) -> Arc<dyn CaptureSink> {
        self.capture_sink_as(Source::Proxy)
    }

    /// A capture sink that records exchanges with another source, such as
    /// the browser crawler's proxy.
    pub fn capture_sink_as(&self, source: Source) -> Arc<dyn CaptureSink> {
        Arc::new(ProxyRecorder::new(
            Arc::clone(&self.store),
            Arc::clone(&self.plugins),
            source,
        ))
    }

    /// Decides which HTTPS tunnels the proxy decrypts, using this
    /// project's scope.
    pub fn intercept_policy(&self, mode: InterceptMode) -> Arc<dyn InterceptPolicy> {
        Arc::new(ScopeInterception::new(Arc::clone(&self.store), mode))
    }

    // Audit ---------------------------------------------------------------

    pub fn audit(&self, event: AuditEvent) -> Result<()> {
        Ok(self.store.append_audit(&event)?)
    }

    pub fn audit_log(&self, limit: u32, offset: u32) -> Result<Vec<AuditEvent>> {
        Ok(self.store.audit_events(limit.clamp(1, MAX_PAGE), offset)?)
    }
}
