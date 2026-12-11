//! Sending requests on the user's behalf. Every send, whichever client asks
//! for it, goes through [`Krypton::send_request`], which checks scope
//! against the real destination and writes an audit entry whether the
//! send is allowed or refused.

use std::fmt;
use std::str::FromStr;

use krypton_domain::{Actor, AuditEvent, AuditOutcome, ExchangeId, ExchangeRecord, Source};
use krypton_proxy::client::{self, ClientOptions};
use krypton_scope::Decision;
use serde::Serialize;
use url::Url;
use uuid::Uuid;

use crate::scanner;
use crate::service::{AppError, Krypton};
use crate::sitemap::{self, ExchangeView};
use crate::variables::expand;

/// Setting that controls whether MCP clients may send traffic.
const MCP_SEND_SETTING: &str = "mcp.send";

/// Whether MCP clients may send requests in this project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum McpSendPolicy {
    /// MCP clients cannot send anything. The default.
    Off,
    /// MCP clients may send requests to in-scope targets, within the
    /// server's quota.
    InScope,
}

impl fmt::Display for McpSendPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            McpSendPolicy::Off => "off",
            McpSendPolicy::InScope => "in_scope",
        })
    }
}

impl FromStr for McpSendPolicy {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "off" => Ok(McpSendPolicy::Off),
            "in_scope" | "in-scope" => Ok(McpSendPolicy::InScope),
            other => Err(format!(
                "unknown MCP send policy `{other}`; expected `off` or `in-scope`"
            )),
        }
    }
}

/// A request to send.
#[derive(Debug, Clone)]
pub struct SendRequest {
    /// `scheme://host[:port]` to send to.
    pub target: String,
    /// The raw request, sent byte for byte (except that an absolute URL in
    /// the request line becomes origin form).
    pub request: Vec<u8>,
    /// The exchange this request was derived from, if any.
    pub parent: Option<ExchangeId>,
    /// The Repeater tab sending it, whose history the exchange joins.
    pub tab: Option<Uuid>,
    /// Replace `{{name}}` with project variables first (ADR 0008). Not
    /// available to MCP clients.
    pub use_variables: bool,
    /// Send as this role, with its headers and session (ADR 0016). Not
    /// available to MCP clients.
    pub role: Option<String>,
}

impl SendRequest {
    /// A request with no parent, tab or variables.
    pub fn new(target: impl Into<String>, request: Vec<u8>) -> Self {
        Self {
            target: target.into(),
            request,
            parent: None,
            tab: None,
            use_variables: false,
            role: None,
        }
    }
}

/// Client settings for sending to real servers: verification against the
/// Mozilla roots and the default timeouts and capture limit.
pub fn default_client_options() -> Result<ClientOptions, AppError> {
    let tls = krypton_tls::client_config().map_err(|e| AppError::Invalid(e.to_string()))?;
    Ok(ClientOptions::new(tls))
}

/// Turns a recorded HTTP/2 request into an HTTP/1.1 one so Repeater can
/// send it: the version token becomes `HTTP/1.1`, and a body without a
/// length gets a `Content-Length`, since HTTP/2 carries lengths in its
/// frames instead.
fn http1_from_http2(recorded: &[u8]) -> Vec<u8> {
    let head_len = krypton_http_model::find_head_end(recorded).unwrap_or(recorded.len());
    let (head, body) = recorded.split_at(head_len);
    let line_end = head
        .iter()
        .position(|&b| b == b'\n')
        .map_or(head.len(), |i| i + 1);
    let (line, headers) = head.split_at(line_end);
    let line = String::from_utf8_lossy(line);
    let line = line.trim_end();
    let line = line.strip_suffix(" HTTP/2").unwrap_or(line);

    let mut out = format!("{line} HTTP/1.1\r\n").into_bytes();
    let headers_only = headers.strip_suffix(b"\r\n").unwrap_or(headers);
    out.extend_from_slice(headers_only);
    let has_length = String::from_utf8_lossy(headers).lines().any(|l| {
        let name = l.split(':').next().unwrap_or_default().trim();
        name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
    });
    if !body.is_empty() && !has_length {
        out.extend_from_slice(format!("content-length: {}\r\n", body.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// Ties a send to the job making it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct JobLink {
    pub id: Uuid,
    pub source: Source,
}

fn source_for(actor: &Actor) -> Source {
    match actor {
        Actor::Mcp(_) => Source::Mcp,
        _ => Source::Repeater,
    }
}

impl Krypton {
    pub fn mcp_send_policy(&self) -> Result<McpSendPolicy, AppError> {
        match self.store().setting(MCP_SEND_SETTING)? {
            None => Ok(McpSendPolicy::Off),
            Some(value) => value.parse().map_err(AppError::Invalid),
        }
    }

    /// Changes whether MCP clients may send traffic. Refused when the
    /// caller is itself an MCP client: only a person can widen what an AI
    /// client is allowed to do.
    pub fn set_mcp_send_policy(
        &self,
        actor: &Actor,
        policy: McpSendPolicy,
    ) -> Result<(), AppError> {
        if actor.is_agent() {
            self.audit(
                AuditEvent::now(actor, "settings.mcp_send", AuditOutcome::Denied)
                    .with_detail(format!("attempted to set {policy}")),
            )?;
            return Err(AppError::NotPermitted(
                "MCP clients cannot change what MCP clients are allowed to do".into(),
            ));
        }
        self.store()
            .set_setting(MCP_SEND_SETTING, &policy.to_string())?;
        self.audit(
            AuditEvent::now(actor, "settings.mcp_send", AuditOutcome::Allowed)
                .with_detail(policy.to_string()),
        )
    }

    /// The checks every send on a person's or an AI client's behalf goes
    /// through: MCP clients need the project's MCP send policy, and the
    /// destination must be in scope. Refusals are audited under `action`.
    pub(crate) fn check_send(
        &self,
        actor: &Actor,
        action: &str,
        url: &str,
    ) -> Result<Decision, AppError> {
        if matches!(actor, Actor::Mcp(_)) && self.mcp_send_policy()? == McpSendPolicy::Off {
            let reason = "sending through MCP is turned off for this project; \
                          a person can allow it with `krypton settings mcp-send in-scope`";
            self.audit(
                AuditEvent::now(actor, action, AuditOutcome::Denied)
                    .with_target(url)
                    .with_detail(reason),
            )?;
            return Err(AppError::NotPermitted(reason.into()));
        }
        let decision = self.scope()?.evaluate_url(url)?;
        if !decision.is_in_scope() {
            self.audit(
                AuditEvent::now(actor, action, AuditOutcome::Denied)
                    .with_target(url)
                    .with_detail(decision.explanation.clone()),
            )?;
            return Err(AppError::OutOfScope(decision));
        }
        Ok(decision)
    }

    /// Sends one request after checking scope (and, for MCP clients, the
    /// project's MCP send policy). Records the exchange and returns it,
    /// including when the send itself failed on the network.
    pub async fn send_request(
        &self,
        actor: &Actor,
        request: SendRequest,
        options: &ClientOptions,
    ) -> Result<ExchangeRecord, AppError> {
        Ok(self.send(actor, request, options, None).await?.0)
    }

    /// Sends as [`Krypton::send_request`] does and also returns the
    /// response bytes. A send for a job is tagged with the job and its
    /// source, and is not audited on its own when allowed: the job is
    /// audited when it starts and ends (ADR 0014). Refusals still are.
    pub(crate) async fn send(
        &self,
        actor: &Actor,
        request: SendRequest,
        options: &ClientOptions,
        job: Option<JobLink>,
    ) -> Result<(ExchangeRecord, Option<Vec<u8>>), AppError> {
        match request.role.clone() {
            Some(role) => self.send_as(actor, &role, request, options, job).await,
            None => self.send_once(actor, request, options, job).await,
        }
    }

    /// Stores a request KRYPTON sent and its response as an exchange, and
    /// gives it to the site map and the passive checks.
    pub(crate) fn record_sent(
        &self,
        prepared: &client::Prepared,
        sent: &client::Sent,
        source: Source,
        job: Option<JobLink>,
        parent: Option<ExchangeId>,
    ) -> Result<ExchangeRecord, AppError> {
        let url = prepared.url().to_string();
        let store = self.store();
        let request_blob = store.put_blob(&sent.request.bytes)?;
        let response_blob = sent
            .response
            .as_ref()
            .map(|r| store.put_blob(&r.bytes))
            .transpose()?;
        let record = ExchangeRecord {
            id: ExchangeId::new(),
            source,
            method: prepared.method().to_string(),
            url,
            host: prepared.host().to_string(),
            port: prepared.port(),
            protocol: prepared.protocol().to_string(),
            request_blob,
            request_size: sent.request.total_len,
            request_truncated: sent.request.truncated,
            original_request_blob: None,
            original_request_size: None,
            response_blob,
            response_size: sent.response.as_ref().map(|r| r.total_len),
            response_truncated: sent.response.as_ref().is_some_and(|r| r.truncated),
            original_response_blob: None,
            original_response_size: None,
            rewrites: Vec::new(),
            job: job.map(|j| j.id),
            status_code: sent.status,
            started_at: sent.started_at,
            duration_ms: Some(u64::try_from(sent.duration.as_millis()).unwrap_or(u64::MAX)),
            in_scope: true,
            error: sent.error.clone(),
            parent,
        };
        store.insert_exchange(&record)?;
        let view = ExchangeView {
            exchange: record.id,
            method: &record.method,
            url: &record.url,
            at: record.started_at,
            status: record.status_code,
            request: &sent.request.bytes,
            response: sent.response.as_ref().map(|r| r.bytes.as_slice()),
        };
        sitemap::index(store, &view);
        scanner::passive(store, self.plugin_host(), &view);
        Ok(record)
    }

    /// One send with no role handling.
    pub(crate) async fn send_once(
        &self,
        actor: &Actor,
        request: SendRequest,
        options: &ClientOptions,
        job: Option<JobLink>,
    ) -> Result<(ExchangeRecord, Option<Vec<u8>>), AppError> {
        let source = job.map_or_else(|| source_for(actor), |j| j.source);
        if let Some(tab) = request.tab
            && self.store().repeater_tab(tab)?.is_none()
        {
            return Err(AppError::NotFound(format!("no Repeater tab with id {tab}")));
        }
        let (target, bytes, used) = if request.use_variables {
            if actor.is_agent() {
                return Err(AppError::NotPermitted(
                    "MCP clients cannot use project variables".into(),
                ));
            }
            let values = self.variable_values()?;
            let (target, mut used) = expand(request.target.as_bytes(), &values);
            let (bytes, in_request) = expand(&request.request, &values);
            used.extend(in_request);
            (String::from_utf8_lossy(&target).into_owned(), bytes, used)
        } else {
            (
                request.target.clone(),
                request.request.clone(),
                Default::default(),
            )
        };
        let prepared = client::prepare(&target, &bytes, options.tls.clone())
            .map_err(|e| AppError::Invalid(e.to_string()))?;
        let url = prepared.url().to_string();
        let action = format!("{}.send", source.as_str());

        let decision = self.check_send(actor, &action, &url)?;
        let sent = prepared.send(options).await;
        let record = self.record_sent(&prepared, &sent, source, job, request.parent)?;
        let store = self.store();

        if let Some(tab) = request.tab {
            store.add_repeater_send(tab, record.id)?;
        }

        if job.is_some() {
            return Ok((record, sent.response.map(|r| r.bytes)));
        }
        let mut outcome = match (&sent.error, sent.status) {
            (Some(error), _) => format!("sent, failed: {error}"),
            (None, Some(status)) => format!("sent, status {status}"),
            (None, None) => "sent".to_string(),
        };
        if !used.is_empty() {
            let names: Vec<_> = used.into_iter().collect();
            outcome.push_str(&format!("; variables {}", names.join(", ")));
        }
        self.audit(
            AuditEvent::now(actor, action, AuditOutcome::Allowed)
                .with_target(url)
                .with_detail(format!(
                    "{outcome}; exchange {}; scope policy version {}",
                    record.id, decision.policy_version
                )),
        )?;
        Ok((record, sent.response.map(|r| r.bytes)))
    }

    /// Sends a stored request again, unchanged, to the same origin. The
    /// stored bytes are used as they are, credentials included; that is the
    /// point of a replay.
    pub async fn replay(
        &self,
        actor: &Actor,
        id: ExchangeId,
        options: &ClientOptions,
    ) -> Result<ExchangeRecord, AppError> {
        let record = self.exchange(id)?;
        if record.method.eq_ignore_ascii_case("CONNECT") {
            return Err(AppError::Invalid(
                "a CONNECT tunnel cannot be replayed; replay the requests inside it".into(),
            ));
        }
        if record.request_truncated {
            return Err(AppError::Invalid(format!(
                "only part of exchange {id}'s request was stored, so it cannot be replayed"
            )));
        }
        let url = Url::parse(&record.url).map_err(|e| {
            AppError::Invalid(format!("stored URL `{}` is invalid: {e}", record.url))
        })?;
        let target = format!("{}://{}:{}", url.scheme(), record.host, record.port);
        let stored = self.store().blob(record.request_blob)?;
        let request = if record.protocol == "HTTP/2" {
            http1_from_http2(&stored)
        } else {
            stored
        };
        self.send_request(
            actor,
            SendRequest {
                parent: Some(id),
                ..SendRequest::new(target, request)
            },
            options,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::http1_from_http2;

    #[test]
    fn http2_records_become_http1_requests() {
        let recorded = b"POST /cart HTTP/2\r\nhost: shop.test\r\ncookie: a=1\r\n\r\n{\"id\":1}";
        assert_eq!(
            String::from_utf8(http1_from_http2(recorded)).expect("utf8"),
            "POST /cart HTTP/1.1\r\nhost: shop.test\r\ncookie: a=1\r\ncontent-length: 8\r\n\r\n{\"id\":1}"
        );
    }

    #[test]
    fn existing_lengths_and_empty_bodies_are_left_alone() {
        let get = b"GET / HTTP/2\r\nhost: shop.test\r\n\r\n";
        assert_eq!(
            http1_from_http2(get),
            b"GET / HTTP/1.1\r\nhost: shop.test\r\n\r\n"
        );
        let sized = b"PUT /x HTTP/2\r\nhost: a\r\ncontent-length: 2\r\n\r\nhi";
        assert_eq!(
            http1_from_http2(sized),
            b"PUT /x HTTP/1.1\r\nhost: a\r\ncontent-length: 2\r\n\r\nhi"
        );
    }
}
