//! Tauri commands for scanner findings (ADR 0018) and the callback
//! server for blind checks (ADR 0020).

use krypton_application::{CallbackPoll, PassiveScan};
use krypton_domain::{CallbackConfig, Finding, FindingQuery};
use tauri::State;
use uuid::Uuid;

use crate::commands::{ACTOR, Result, text};
use crate::state::AppState;

fn finding_id(id: &str) -> Result<Uuid> {
    Uuid::parse_str(id).map_err(|_| format!("`{id}` is not a valid finding id"))
}

#[tauri::command]
pub async fn findings(
    min_severity: Option<String>,
    status: Option<String>,
    host: Option<String>,
    state: State<'_, AppState>,
) -> Result<Vec<Finding>> {
    let query = FindingQuery {
        min_severity: min_severity
            .filter(|s| !s.is_empty())
            .map(|s| s.parse())
            .transpose()?,
        status: status
            .filter(|s| !s.is_empty())
            .map(|s| s.parse())
            .transpose()?,
        host: host.filter(|h| !h.is_empty()),
        check: None,
        limit: 1000,
        offset: 0,
    };
    state.app()?.findings(&query).map_err(text)
}

#[tauri::command]
pub async fn mark_finding(
    id: String,
    status: String,
    state: State<'_, AppState>,
) -> Result<Finding> {
    let status = status.parse()?;
    state
        .app()?
        .mark_finding(&ACTOR, finding_id(&id)?, status)
        .map_err(text)
}

#[tauri::command]
pub async fn scan_history(state: State<'_, AppState>) -> Result<PassiveScan> {
    state.app()?.scan_history(&ACTOR).map_err(text)
}

/// The callback settings as the frontend sees them: the token is never
/// sent back, only whether one is set.
#[derive(serde::Serialize)]
pub struct CallbackView {
    server: String,
    domain: Option<String>,
    probe_url: Option<String>,
    wait_seconds: u64,
}

#[tauri::command]
pub async fn callback_settings(state: State<'_, AppState>) -> Result<Option<CallbackView>> {
    Ok(state
        .app()?
        .callback_config()
        .map_err(text)?
        .map(|c| CallbackView {
            server: c.server,
            domain: c.domain,
            probe_url: c.probe_url,
            wait_seconds: c.wait_seconds,
        }))
}

/// Saves the callback settings. An empty token keeps the one already set.
#[tauri::command]
pub async fn set_callback_settings(
    server: String,
    token: String,
    domain: Option<String>,
    probe_url: Option<String>,
    wait_seconds: u64,
    state: State<'_, AppState>,
) -> Result<()> {
    let app = state.app()?;
    let token = if token.trim().is_empty() {
        app.callback_config()
            .map_err(text)?
            .map(|c| c.token)
            .ok_or("enter the token the callback server was started with")?
    } else {
        token
    };
    app.set_callback_config(
        &ACTOR,
        Some(CallbackConfig {
            server,
            token,
            domain: domain.filter(|d| !d.trim().is_empty()),
            probe_url: probe_url.filter(|p| !p.trim().is_empty()),
            wait_seconds,
        }),
    )
    .map_err(text)
}

#[tauri::command]
pub async fn clear_callback_settings(state: State<'_, AppState>) -> Result<()> {
    state.app()?.set_callback_config(&ACTOR, None).map_err(text)
}

#[tauri::command]
pub async fn poll_callbacks(state: State<'_, AppState>) -> Result<CallbackPoll> {
    let app = state.app()?;
    let options = app.client_options().map_err(text)?;
    app.poll_callbacks(&ACTOR, &options).await.map_err(text)
}
