//! Tauri commands. Each one is a thin wrapper over the application layer:
//! no scope, redaction or audit logic lives here. Errors are returned as
//! text for the window to show.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;

use krypton_application::{
    HoldRules, InterceptMode, Krypton, McpSendPolicy, MessagePart, Overview, Redaction,
    SendRequest, SiteMapQuery,
};
use krypton_domain::{Actor, AuditEvent, AuditOutcome, ExchangeId, TrafficQuery};
use krypton_http_model::crlf_head;
use krypton_proxy::{Interceptor, Proxy, ProxyConfig, ProxyCredentials};
use krypton_scope::{Decision, HostMatcher, PathPrefix, RuleAction, Scheme, ScopeRule};
use krypton_tls::{CA_CERT_FILE, CertificateAuthority, default_ca_dir};
use tauri::State;
use time::format_description::well_known::Rfc3339;
use tokio::sync::oneshot;

use crate::state::{AppState, RunningProxy};
use crate::views::{
    AuditEntry, EndpointDetailView, EndpointView, ExchangeDetail, ExchangeSummary, HeldView,
    InterceptView, Message, ProxyStatus, RuleInput, RuleView, ScopeView, TrafficFilter,
    WebSocketView, WsMessageView,
};

pub(crate) type Result<T> = std::result::Result<T, String>;

pub(crate) const ACTOR: Actor = Actor::Desktop;

pub(crate) fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

pub(crate) fn parse_id(id: &str) -> Result<ExchangeId> {
    ExchangeId::from_str(id).map_err(|_| format!("`{id}` is not a valid exchange id"))
}

fn ca_dir() -> Result<PathBuf> {
    default_ca_dir().ok_or_else(|| "Could not find a local data directory for the CA.".into())
}

// Projects -----------------------------------------------------------------

#[tauri::command]
pub async fn open_project(path: String, state: State<'_, AppState>) -> Result<Overview> {
    let app = Krypton::open(&PathBuf::from(path.trim())).map_err(text)?;
    let overview = app.overview().map_err(text)?;
    stop_running_proxy(&state).await;
    state.set_project(Some(app));
    Ok(overview)
}

#[tauri::command]
pub async fn create_project(
    path: String,
    name: String,
    state: State<'_, AppState>,
) -> Result<Overview> {
    let name = name.trim();
    if name.is_empty() {
        return Err("Give the project a name.".into());
    }
    let app = Krypton::init(&PathBuf::from(path.trim()), name, &ACTOR).map_err(text)?;
    let overview = app.overview().map_err(text)?;
    stop_running_proxy(&state).await;
    state.set_project(Some(app));
    Ok(overview)
}

#[tauri::command]
pub async fn close_project(state: State<'_, AppState>) -> Result<()> {
    stop_running_proxy(&state).await;
    state.set_project(None);
    Ok(())
}

#[tauri::command]
pub async fn overview(state: State<'_, AppState>) -> Result<Overview> {
    state.app()?.overview().map_err(text)
}

// Traffic ------------------------------------------------------------------

#[tauri::command]
pub async fn list_traffic(
    filter: TrafficFilter,
    state: State<'_, AppState>,
) -> Result<Vec<ExchangeSummary>> {
    let blank = |v: Option<String>| v.filter(|s| !s.trim().is_empty());
    let records = state
        .app()?
        .search_traffic(&TrafficQuery {
            host: blank(filter.host),
            method: blank(filter.method),
            status: filter.status,
            url_contains: blank(filter.search),
            in_scope_only: filter.in_scope_only,
            limit: filter.limit,
            offset: filter.offset,
        })
        .map_err(text)?;
    Ok(records.iter().map(ExchangeSummary::from).collect())
}

pub(crate) fn detail(app: &Krypton, id: ExchangeId, reveal: bool) -> Result<ExchangeDetail> {
    let record = app.exchange(id).map_err(text)?;
    let redaction = if reveal {
        Redaction::Reveal
    } else {
        Redaction::Redact
    };
    let load = |part| -> Result<Option<Message>> {
        Ok(app
            .message(&ACTOR, id, part, redaction)
            .map_err(text)?
            .map(Message::from))
    };
    Ok(ExchangeDetail {
        summary: ExchangeSummary::from(&record),
        request: load(MessagePart::Request)?,
        original_request: load(MessagePart::OriginalRequest)?,
        response: load(MessagePart::Response)?,
        original_response: load(MessagePart::OriginalResponse)?,
        rewrites: record.rewrites.clone(),
    })
}

#[tauri::command]
pub async fn get_exchange(
    id: String,
    reveal: bool,
    state: State<'_, AppState>,
) -> Result<ExchangeDetail> {
    detail(&state.app()?, parse_id(&id)?, reveal)
}

// Site map -----------------------------------------------------------------

#[tauri::command]
pub async fn site_map(
    host: Option<String>,
    in_scope_only: bool,
    state: State<'_, AppState>,
) -> Result<Vec<EndpointView>> {
    let host = host.map(|h| h.trim().to_string()).filter(|h| !h.is_empty());
    let endpoints = state
        .app()?
        .site_map(&SiteMapQuery {
            host,
            in_scope_only,
        })
        .map_err(text)?;
    Ok(endpoints.iter().map(EndpointView::from).collect())
}

#[tauri::command]
pub async fn site_map_endpoint(id: u64, state: State<'_, AppState>) -> Result<EndpointDetailView> {
    Ok(state.app()?.site_map_endpoint(id).map_err(text)?.into())
}

#[tauri::command]
pub async fn rebuild_site_map(state: State<'_, AppState>) -> Result<u64> {
    state.app()?.rebuild_site_map(&ACTOR).map_err(text)
}

// WebSockets ---------------------------------------------------------------

async fn websocket_view(
    app: &Krypton,
    state: &AppState,
    id: ExchangeId,
    limit: u32,
    offset: u32,
) -> Result<WebSocketView> {
    let messages = app.websocket_messages(id, limit, offset).map_err(text)?;
    let live = state
        .proxy
        .lock()
        .await
        .as_ref()
        .is_some_and(|p| p.websockets.is_open(id.as_uuid()));
    Ok(WebSocketView {
        messages: messages.iter().map(WsMessageView::from).collect(),
        total: app.websocket_message_count(id).map_err(text)?,
        live,
    })
}

#[tauri::command]
pub async fn websocket_messages(
    id: String,
    limit: u32,
    offset: u32,
    state: State<'_, AppState>,
) -> Result<WebSocketView> {
    websocket_view(&state.app()?, &state, parse_id(&id)?, limit, offset).await
}

/// Sends a message to the server on a live connection. The application
/// layer checks scope and writes the audit entry.
#[tauri::command]
pub async fn send_websocket_message(
    id: String,
    payload: String,
    binary: bool,
    state: State<'_, AppState>,
) -> Result<()> {
    let app = state.app()?;
    let id = parse_id(&id)?;
    let websockets = state
        .proxy
        .lock()
        .await
        .as_ref()
        .map(|p| p.websockets.clone())
        .ok_or("The proxy is not running, so no connection is open.")?;
    app.send_websocket_message(&ACTOR, &websockets, id, payload.into_bytes(), binary)
        .await
        .map_err(text)
}

// Scope --------------------------------------------------------------------

#[tauri::command]
pub async fn get_scope(state: State<'_, AppState>) -> Result<ScopeView> {
    let policy = state.app()?.scope().map_err(text)?;
    Ok(ScopeView {
        version: policy.version(),
        rules: policy.rules().iter().map(RuleView::from).collect(),
    })
}

fn build_rule(input: RuleInput) -> Result<ScopeRule> {
    let action = match input.action.as_str() {
        "include" => RuleAction::Include,
        "exclude" => RuleAction::Exclude,
        other => return Err(format!("Unknown rule action `{other}`.")),
    };
    let value = input.value.trim();
    let host = match input.kind.as_str() {
        "host" => HostMatcher::exact(value),
        "domain" => HostMatcher::domain(value),
        "ip" => HostMatcher::network(value),
        other => return Err(format!("Unknown rule kind `{other}`.")),
    }
    .map_err(text)?;
    let mut rule = ScopeRule::new(action, host);
    if let Some(scheme) = input.scheme.filter(|s| !s.is_empty()) {
        rule = rule.with_scheme(Scheme::from_str(&scheme).map_err(text)?);
    }
    if let Some(port) = input.port {
        rule = rule.with_port(port).map_err(text)?;
    }
    if let Some(path) = input.path.filter(|p| !p.trim().is_empty()) {
        rule = rule.with_path(PathPrefix::parse(path.trim()).map_err(text)?);
    }
    Ok(rule)
}

#[tauri::command]
pub async fn add_scope_rule(rule: RuleInput, state: State<'_, AppState>) -> Result<u64> {
    state
        .app()?
        .add_scope_rule(&ACTOR, build_rule(rule)?)
        .map_err(text)
}

#[tauri::command]
pub async fn remove_scope_rule(id: String, state: State<'_, AppState>) -> Result<u64> {
    let id = uuid::Uuid::from_str(&id).map_err(|_| format!("`{id}` is not a rule id"))?;
    state.app()?.remove_scope_rule(&ACTOR, id).map_err(text)
}

#[tauri::command]
pub async fn check_url(
    url: String,
    redirect_from: Option<String>,
    state: State<'_, AppState>,
) -> Result<Decision> {
    let app = state.app()?;
    match redirect_from.filter(|f| !f.trim().is_empty()) {
        Some(from) => app.check_redirect(&from, &url),
        None => app.check_target(&url),
    }
    .map_err(text)
}

// Repeater -----------------------------------------------------------------

/// Sends copies of a request so they reach the server together, for race
/// conditions. Each copy is recorded; responses come back grouped.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn race(
    target: String,
    request: String,
    raw: bool,
    count: u32,
    role: Option<String>,
    parent: Option<String>,
    http2: bool,
    state: State<'_, AppState>,
) -> Result<krypton_application::RaceReport> {
    let app = state.app()?;
    let bytes = if raw {
        request.into_bytes()
    } else {
        crlf_head(request.as_bytes())
    };
    let parent = parent
        .filter(|p| !p.is_empty())
        .map(|p| parse_id(&p))
        .transpose()?;
    let options = app.client_options().map_err(text)?;
    app.race(
        &ACTOR,
        &krypton_application::RaceSpec {
            target,
            request: bytes,
            count,
            role,
            parent,
            http2,
        },
        &options,
    )
    .await
    .map_err(text)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
pub async fn send_request(
    target: String,
    request: String,
    parent: Option<String>,
    raw: bool,
    tab: Option<String>,
    use_variables: bool,
    role: Option<String>,
    state: State<'_, AppState>,
) -> Result<ExchangeDetail> {
    let app = state.app()?;
    let bytes = if raw {
        request.into_bytes()
    } else {
        crlf_head(request.as_bytes())
    };
    let parent = parent
        .filter(|p| !p.is_empty())
        .map(|p| parse_id(&p))
        .transpose()?;
    let tab = tab
        .map(|t| uuid::Uuid::parse_str(&t).map_err(|_| format!("`{t}` is not a valid tab id")))
        .transpose()?;
    let options = app.client_options().map_err(text)?;
    let record = app
        .send_request(
            &ACTOR,
            SendRequest {
                parent,
                tab,
                use_variables,
                role: role.filter(|r| !r.is_empty()),
                ..SendRequest::new(target, bytes)
            },
            &options,
        )
        .await
        .map_err(text)?;
    detail(&app, record.id, false)
}

#[tauri::command]
pub async fn replay(id: String, state: State<'_, AppState>) -> Result<ExchangeDetail> {
    let app = state.app()?;
    let options = app.client_options().map_err(text)?;
    let record = app
        .replay(&ACTOR, parse_id(&id)?, &options)
        .await
        .map_err(text)?;
    detail(&app, record.id, false)
}

// Audit --------------------------------------------------------------------

#[tauri::command]
pub async fn audit_log(limit: u32, state: State<'_, AppState>) -> Result<Vec<AuditEntry>> {
    let events = state.app()?.audit_log(limit, 0).map_err(text)?;
    Ok(events
        .into_iter()
        .map(|e| AuditEntry {
            at: e.at.format(&Rfc3339).unwrap_or_default(),
            actor: e.actor,
            action: e.action,
            outcome: e.outcome.as_str().to_string(),
            target: e.target,
            detail: e.detail,
        })
        .collect())
}

// Proxy and CA -------------------------------------------------------------

fn current_ca() -> (Option<String>, Option<String>) {
    let Ok(dir) = ca_dir() else {
        return (None, None);
    };
    match CertificateAuthority::load(&dir) {
        Ok(ca) => (
            Some(dir.join(CA_CERT_FILE).display().to_string()),
            Some(ca.fingerprint()),
        ),
        Err(_) => (None, None),
    }
}

#[tauri::command]
pub async fn proxy_status(state: State<'_, AppState>) -> Result<ProxyStatus> {
    let proxy = state.proxy.lock().await;
    let (ca_path, ca_fingerprint) = current_ca();
    Ok(ProxyStatus {
        running: proxy.is_some(),
        address: proxy.as_ref().map(|p| p.address.to_string()),
        intercept_fingerprint: proxy.as_ref().and_then(|p| p.intercept.clone()),
        ca_path,
        ca_fingerprint,
    })
}

#[tauri::command]
pub async fn create_ca() -> Result<String> {
    let dir = ca_dir()?;
    let ca = CertificateAuthority::generate().map_err(text)?;
    ca.save(&dir, false).map_err(text)?;
    Ok(ca.fingerprint())
}

#[tauri::command]
pub async fn start_proxy(
    listen: String,
    intercept_https: bool,
    intercept_out_of_scope: bool,
    auth: Option<String>,
    state: State<'_, AppState>,
) -> Result<ProxyStatus> {
    let app = state.app()?;
    let address: SocketAddr = listen
        .trim()
        .parse()
        .map_err(|_| format!("`{listen}` is not an address like 127.0.0.1:8080."))?;
    if !address.ip().is_loopback() {
        // Listening beyond this machine is a deliberate CLI-only choice.
        return Err(
            "The desktop app only listens on loopback addresses. Use the CLI with \
             --allow-remote to listen on other addresses."
                .into(),
        );
    }
    {
        let mut running = state.proxy.lock().await;
        if running.is_some() {
            return Err("The proxy is already running.".into());
        }

        let auth = auth
            .as_deref()
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .map(str::parse::<ProxyCredentials>)
            .transpose()?;
        let upstream = app.upstream_proxy().map_err(text)?;
        let config = ProxyConfig {
            listen: address,
            upstream: upstream.clone(),
            auth: auth.clone(),
            ..ProxyConfig::default()
        };
        let mut proxy = Proxy::bind(config, app.capture_sink())
            .await
            .map_err(|e| format!("Could not listen on {address}: {e}"))?
            .with_holds(state.intercept()?.controller())
            .with_rewriter(app.rewriter());
        let mut intercept = None;
        if intercept_https {
            let ca = CertificateAuthority::load(&ca_dir()?).map_err(text)?;
            let fingerprint = ca.fingerprint();
            let mode = if intercept_out_of_scope {
                InterceptMode::All
            } else {
                InterceptMode::InScope
            };
            let interceptor = Arc::new(Interceptor::new(ca).map_err(text)?);
            proxy = proxy.with_interception(interceptor, app.intercept_policy(mode));
            intercept = Some(fingerprint);
        }
        let bound = proxy.local_addr().map_err(text)?;
        let mut detail = match &intercept {
            None => "HTTPS tunnelled without inspection".to_string(),
            Some(fp) if intercept_out_of_scope => {
                format!("HTTPS decrypted for all hosts with CA {fp}")
            }
            Some(fp) => format!("HTTPS decrypted for in-scope hosts with CA {fp}"),
        };
        if let Some(upstream) = &upstream {
            detail.push_str(&format!("; through {upstream}"));
        }
        if let Some(auth) = &auth {
            detail.push_str(&format!("; clients log in as {}", auth.username));
        }
        app.audit(
            AuditEvent::now(&ACTOR, "proxy.start", AuditOutcome::Allowed)
                .with_target(bound.to_string())
                .with_detail(detail),
        )
        .map_err(text)?;

        let websockets = proxy.websockets();
        let (stop, stopped) = oneshot::channel::<()>();
        // History retention runs while the proxy does, if a policy is set.
        let retention = app.clone();
        let task = tauri::async_runtime::spawn(async move {
            let pruning = retention.spawn_retention(ACTOR);
            let result = proxy
                .run(async {
                    let _ = stopped.await;
                })
                .await;
            pruning.abort();
            result
        });
        *running = Some(RunningProxy {
            address: bound,
            intercept,
            websockets,
            stop,
            task,
        });
    }
    proxy_status(state).await
}

/// Stops the proxy if one is running and records it.
async fn stop_running_proxy(state: &AppState) {
    let Some(running) = state.proxy.lock().await.take() else {
        return;
    };
    let _ = running.stop.send(());
    if let Err(e) = running.task.await {
        tracing::warn!("proxy task ended badly: {e}");
    }
    if let Ok(app) = state.app() {
        let _ = app.audit(
            AuditEvent::now(&ACTOR, "proxy.stop", AuditOutcome::Allowed)
                .with_target(running.address.to_string()),
        );
    }
}

#[tauri::command]
pub async fn stop_proxy(state: State<'_, AppState>) -> Result<ProxyStatus> {
    stop_running_proxy(&state).await;
    proxy_status(state).await
}

// Intercept ----------------------------------------------------------------

fn intercept_view(state: &AppState) -> Result<InterceptView> {
    let session = state.intercept()?;
    Ok(InterceptView {
        enabled: session.is_enabled(),
        rules: session.rules(),
        held: session.pending().iter().map(HeldView::from).collect(),
    })
}

#[tauri::command]
pub async fn intercept_state(state: State<'_, AppState>) -> Result<InterceptView> {
    intercept_view(&state)
}

#[tauri::command]
pub async fn set_intercept_enabled(
    enabled: bool,
    state: State<'_, AppState>,
) -> Result<InterceptView> {
    state
        .intercept()?
        .set_enabled(&ACTOR, enabled)
        .map_err(text)?;
    intercept_view(&state)
}

#[tauri::command]
pub async fn set_hold_rules(rules: HoldRules, state: State<'_, AppState>) -> Result<InterceptView> {
    state.intercept()?.set_rules(&ACTOR, rules).map_err(text)?;
    intercept_view(&state)
}

/// Forwards a held request. `edited` replaces the request when given;
/// `fix_length` corrects its Content-Length first.
#[tauri::command]
pub async fn forward_held(
    id: u64,
    edited: Option<String>,
    fix_length: bool,
    state: State<'_, AppState>,
) -> Result<InterceptView> {
    state
        .intercept()?
        .forward(&ACTOR, id, edited.map(String::into_bytes), fix_length)
        .map_err(text)?;
    intercept_view(&state)
}

#[tauri::command]
pub async fn drop_held(id: u64, state: State<'_, AppState>) -> Result<InterceptView> {
    state.intercept()?.drop_request(&ACTOR, id).map_err(text)?;
    intercept_view(&state)
}

// Settings -----------------------------------------------------------------

#[tauri::command]
pub async fn mcp_send_policy(state: State<'_, AppState>) -> Result<McpSendPolicy> {
    state.app()?.mcp_send_policy().map_err(text)
}

#[tauri::command]
pub async fn set_mcp_send_policy(
    policy: String,
    state: State<'_, AppState>,
) -> Result<McpSendPolicy> {
    let policy: McpSendPolicy = policy.parse()?;
    let app = state.app()?;
    app.set_mcp_send_policy(&ACTOR, policy).map_err(text)?;
    Ok(policy)
}
