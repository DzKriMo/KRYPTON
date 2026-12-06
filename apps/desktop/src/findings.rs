//! Tauri commands for scanner findings (ADR 0018) and the callback
//! server for blind checks (ADR 0020).

use krypton_application::{
    CallbackPoll, ExportManifest, ExportOptions, Krypton, PassiveScan, PluginInfo, PluginManifest,
    PluginPermission, PruneSummary, Redactor, ReportOptions, RetentionPolicy, render_html,
    render_markdown,
};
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

fn redactor(patterns: &[String], reveal: bool) -> Result<Redactor> {
    if reveal {
        return Ok(Redactor::none());
    }
    Redactor::new(patterns).map_err(text)
}

/// A report as text, for the frontend to save.
#[tauri::command]
pub async fn report_text(
    format: String,
    min_severity: Option<String>,
    statuses: Vec<String>,
    include_messages: bool,
    redact: Vec<String>,
    reveal: bool,
    state: State<'_, AppState>,
) -> Result<String> {
    let options = ReportOptions {
        min_severity: min_severity
            .filter(|s| !s.is_empty())
            .map(|s| s.parse())
            .transpose()?,
        statuses: statuses
            .iter()
            .map(|s| s.parse())
            .collect::<std::result::Result<_, String>>()?,
        host: None,
        include_messages,
        redactor: redactor(&redact, reveal)?,
    };
    let report = state.app()?.report(&ACTOR, &options).map_err(text)?;
    match format.as_str() {
        "html" => Ok(render_html(&report)),
        "json" => serde_json::to_string_pretty(&report).map_err(text),
        _ => Ok(render_markdown(&report)),
    }
}

#[tauri::command]
pub async fn export_project(
    dir: String,
    in_scope_only: bool,
    redact: Vec<String>,
    reveal: bool,
    state: State<'_, AppState>,
) -> Result<ExportManifest> {
    state
        .app()?
        .export_project(
            &ACTOR,
            std::path::Path::new(dir.trim()),
            &ExportOptions {
                redactor: redactor(&redact, reveal)?,
                in_scope_only,
            },
        )
        .map_err(text)
}

#[tauri::command]
pub async fn retention_policy(state: State<'_, AppState>) -> Result<Option<RetentionPolicy>> {
    state.app()?.retention_policy().map_err(text)
}

/// Saves the policy, or clears it with `None`.
#[tauri::command]
pub async fn set_retention_policy(
    policy: Option<RetentionPolicy>,
    state: State<'_, AppState>,
) -> Result<()> {
    state
        .app()?
        .set_retention_policy(&ACTOR, policy)
        .map_err(text)
}

/// Applies the saved policy now; with `dry_run`, only counts.
#[tauri::command]
pub async fn prune_history(dry_run: bool, state: State<'_, AppState>) -> Result<PruneSummary> {
    let app = state.app()?;
    let policy = app
        .retention_policy()
        .map_err(text)?
        .ok_or("set a retention policy first")?;
    app.prune_history(&ACTOR, &policy, dry_run).map_err(text)
}

#[tauri::command]
pub async fn plugins(state: State<'_, AppState>) -> Result<Vec<PluginInfo>> {
    state.app()?.plugins().map_err(text)
}

/// A plugin folder's manifest, read and checked but not installed.
#[tauri::command]
pub async fn inspect_plugin(dir: String) -> Result<PluginManifest> {
    Krypton::inspect_plugin(std::path::Path::new(dir.trim())).map_err(text)
}

#[tauri::command]
pub async fn install_plugin(
    dir: String,
    grant: Vec<PluginPermission>,
    state: State<'_, AppState>,
) -> Result<PluginInfo> {
    state
        .app()?
        .install_plugin(&ACTOR, std::path::Path::new(dir.trim()), &grant)
        .map_err(text)
}

#[tauri::command]
pub async fn set_plugin_enabled(
    id: String,
    enabled: bool,
    state: State<'_, AppState>,
) -> Result<()> {
    state
        .app()?
        .set_plugin_enabled(&ACTOR, &id, enabled)
        .map_err(text)
}

#[tauri::command]
pub async fn remove_plugin(id: String, state: State<'_, AppState>) -> Result<()> {
    state.app()?.remove_plugin(&ACTOR, &id).map_err(text)
}

#[tauri::command]
pub async fn merge_project(
    dir: String,
    with_scope: bool,
    state: State<'_, AppState>,
) -> Result<krypton_application::MergeSummary> {
    state
        .app()?
        .merge_project(&ACTOR, std::path::Path::new(dir.trim()), with_scope)
        .map_err(text)
}
