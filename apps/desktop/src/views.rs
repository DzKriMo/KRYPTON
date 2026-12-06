//! Shapes sent to the front end. They are flat and use plain strings so
//! the TypeScript side does not need to know about Rust types.

use krypton_application::{MessageView, SiteMapEndpoint, SiteMapEndpointDetail};
use krypton_domain::{ExchangeRecord, WsMessage};
use krypton_scope::ScopeRule;
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;

/// Most message bytes sent to the window. Larger messages are cut and say
/// so; the CLI can show them in full.
const MAX_DISPLAY_BYTES: usize = 1024 * 1024;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExchangeSummary {
    pub id: String,
    pub source: String,
    pub method: String,
    pub url: String,
    pub host: String,
    pub port: u16,
    pub protocol: String,
    pub status: Option<u16>,
    pub in_scope: bool,
    pub started_at: String,
    pub duration_ms: Option<u64>,
    pub request_size: u64,
    pub response_size: Option<u64>,
    pub error: Option<String>,
    pub parent: Option<String>,
}

impl From<&ExchangeRecord> for ExchangeSummary {
    fn from(r: &ExchangeRecord) -> Self {
        Self {
            id: r.id.to_string(),
            source: r.source.to_string(),
            method: r.method.clone(),
            url: r.url.clone(),
            host: r.host.clone(),
            port: r.port,
            protocol: r.protocol.clone(),
            status: r.status_code,
            in_scope: r.in_scope,
            started_at: r.started_at.format(&Rfc3339).unwrap_or_default(),
            duration_ms: r.duration_ms,
            request_size: r.request_size,
            response_size: r.response_size,
            error: r.error.clone(),
            parent: r.parent.map(|p| p.to_string()),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Message {
    /// The message as text. Invalid UTF-8 is replaced, and `binary` says so.
    pub text: String,
    pub binary: bool,
    /// Size on the wire.
    pub size: u64,
    /// True if only the first part was stored.
    pub stored_truncated: bool,
    /// True if the text was cut for display.
    pub display_truncated: bool,
    pub redacted_headers: usize,
}

impl From<MessageView> for Message {
    fn from(view: MessageView) -> Self {
        let display_truncated = view.bytes.len() > MAX_DISPLAY_BYTES;
        let shown = &view.bytes[..view.bytes.len().min(MAX_DISPLAY_BYTES)];
        let binary = std::str::from_utf8(shown).is_err();
        Self {
            text: String::from_utf8_lossy(shown).into_owned(),
            binary,
            size: view.total_len,
            stored_truncated: view.truncated,
            display_truncated,
            redacted_headers: view.redacted_headers,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExchangeDetail {
    pub summary: ExchangeSummary,
    pub request: Option<Message>,
    /// The client's request, if it was changed before forwarding.
    pub original_request: Option<Message>,
    pub response: Option<Message>,
    /// The server's response, if rules changed it before the client got it.
    pub original_response: Option<Message>,
    /// Match-and-replace rules that changed the exchange, and notes.
    pub rewrites: Vec<String>,
}

/// Most bytes of one WebSocket message sent to the window.
const MAX_WS_DISPLAY_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WsMessageView {
    pub seq: u64,
    pub direction: String,
    /// `text`, `binary`, `close`, `ping`, `pong` or `other`.
    pub kind: String,
    /// The payload as text. Invalid UTF-8 is replaced, and `binary` says so.
    pub text: String,
    pub binary: bool,
    pub size: u64,
    pub stored_truncated: bool,
    pub display_truncated: bool,
    pub compressed: bool,
    pub injected: bool,
    pub at: String,
}

impl From<&WsMessage> for WsMessageView {
    fn from(m: &WsMessage) -> Self {
        let shown = &m.payload[..m.payload.len().min(MAX_WS_DISPLAY_BYTES)];
        // Close messages are shown as their code and reason rather than the
        // two raw status bytes.
        let (text, binary) = match m.close_status() {
            Some((code, reason)) if reason.is_empty() => (format!("close code {code}"), false),
            Some((code, reason)) => (format!("close code {code}: {reason}"), false),
            None => (
                String::from_utf8_lossy(shown).into_owned(),
                std::str::from_utf8(shown).is_err(),
            ),
        };
        Self {
            seq: m.seq,
            direction: m.direction.to_string(),
            kind: m.kind().to_string(),
            text,
            binary,
            size: m.size,
            stored_truncated: m.truncated,
            display_truncated: m.payload.len() > MAX_WS_DISPLAY_BYTES,
            compressed: m.compressed,
            injected: m.injected,
            at: m.at.format(&Rfc3339).unwrap_or_default(),
        }
    }
}

#[derive(Serialize)]
pub struct Count {
    pub value: String,
    pub count: u64,
}

fn counts<T: ToString>(items: &[(T, u64)]) -> Vec<Count> {
    items
        .iter()
        .map(|(value, count)| Count {
            value: value.to_string(),
            count: *count,
        })
        .collect()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointView {
    pub id: u64,
    pub origin: String,
    pub method: String,
    pub path: String,
    pub hits: u64,
    pub statuses: Vec<Count>,
    pub content_types: Vec<Count>,
    pub param_count: u64,
    pub in_scope: bool,
    pub last_seen: String,
    pub last_exchange: String,
    pub last_url: String,
}

impl From<&SiteMapEndpoint> for EndpointView {
    fn from(e: &SiteMapEndpoint) -> Self {
        let s = &e.endpoint;
        Self {
            id: s.id,
            origin: s.key.origin(),
            method: s.key.method.clone(),
            path: s.key.path.clone(),
            hits: s.hits,
            statuses: counts(&s.statuses),
            content_types: counts(&s.content_types),
            param_count: s.param_count,
            in_scope: e.in_scope,
            last_seen: s.last_seen.format(&Rfc3339).unwrap_or_default(),
            last_exchange: s.last_exchange.to_string(),
            last_url: s.last_url.clone(),
        }
    }
}

#[derive(Serialize)]
pub struct ParamView {
    pub location: String,
    pub name: String,
    pub count: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EndpointDetailView {
    #[serde(flatten)]
    pub endpoint: EndpointView,
    pub first_seen: String,
    pub params: Vec<ParamView>,
    pub sample_urls: Vec<String>,
    pub scope_explanation: String,
}

impl From<SiteMapEndpointDetail> for EndpointDetailView {
    fn from(d: SiteMapEndpointDetail) -> Self {
        let first_seen = d
            .endpoint
            .summary
            .first_seen
            .format(&Rfc3339)
            .unwrap_or_default();
        let params = d
            .endpoint
            .params
            .iter()
            .map(|p| ParamView {
                location: p.location.to_string(),
                name: p.name.clone(),
                count: p.count,
            })
            .collect();
        let summary = SiteMapEndpoint {
            endpoint: d.endpoint.summary,
            in_scope: d.in_scope,
        };
        Self {
            endpoint: EndpointView::from(&summary),
            first_seen,
            params,
            sample_urls: d.endpoint.sample_urls,
            scope_explanation: d.scope_explanation,
        }
    }
}

#[derive(Serialize)]
pub struct WebSocketView {
    pub messages: Vec<WsMessageView>,
    pub total: u64,
    /// True while the connection is open through the running proxy, so
    /// messages can be sent into it.
    pub live: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HeldView {
    pub id: u64,
    /// `request` or `response`.
    pub kind: &'static str,
    pub method: String,
    pub url: String,
    pub text: String,
    /// True if the request is not valid UTF-8. Such requests can only be
    /// forwarded unchanged or dropped, since editing the text would alter
    /// bytes the user never touched.
    pub binary: bool,
    pub held_at: String,
}

impl From<&krypton_application::HeldRequest> for HeldView {
    fn from(held: &krypton_application::HeldRequest) -> Self {
        Self {
            id: held.id,
            kind: match held.kind {
                krypton_application::HeldKind::Request => "request",
                krypton_application::HeldKind::Response => "response",
                krypton_application::HeldKind::WebSocketToServer => "ws_to_server",
                krypton_application::HeldKind::WebSocketToClient => "ws_to_client",
            },
            method: held.method.clone(),
            url: held.url.clone(),
            text: String::from_utf8_lossy(&held.bytes).into_owned(),
            binary: std::str::from_utf8(&held.bytes).is_err(),
            held_at: held.held_at.format(&Rfc3339).unwrap_or_default(),
        }
    }
}

#[derive(Serialize)]
pub struct InterceptView {
    pub enabled: bool,
    pub rules: krypton_application::HoldRules,
    pub held: Vec<HeldView>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct TrafficFilter {
    pub host: Option<String>,
    pub method: Option<String>,
    pub status: Option<u16>,
    pub search: Option<String>,
    pub in_scope_only: bool,
    pub limit: u32,
    pub offset: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleInput {
    /// `include` or `exclude`.
    pub action: String,
    /// `host`, `domain` or `ip`.
    pub kind: String,
    pub value: String,
    pub scheme: Option<String>,
    pub port: Option<u16>,
    pub path: Option<String>,
}

#[derive(Serialize)]
pub struct RuleView {
    pub id: String,
    pub action: String,
    pub text: String,
}

impl From<&ScopeRule> for RuleView {
    fn from(rule: &ScopeRule) -> Self {
        Self {
            id: rule.id.to_string(),
            action: rule.action.to_string(),
            text: rule.to_string(),
        }
    }
}

#[derive(Serialize)]
pub struct ScopeView {
    pub version: u64,
    pub rules: Vec<RuleView>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyStatus {
    pub running: bool,
    pub address: Option<String>,
    pub intercept_fingerprint: Option<String>,
    pub ca_path: Option<String>,
    pub ca_fingerprint: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntry {
    pub at: String,
    pub actor: String,
    pub action: String,
    pub outcome: String,
    pub target: Option<String>,
    pub detail: Option<String>,
}
