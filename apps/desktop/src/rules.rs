//! Tauri commands for match-and-replace rules and the upstream proxy
//! (ADR 0011). Thin wrappers over the application layer, which validates
//! and audits.

use krypton_domain::RewriteRule;
use tauri::State;
use uuid::Uuid;

use crate::commands::{ACTOR, Result, text};
use crate::state::AppState;

#[tauri::command]
pub async fn rewrite_rules(state: State<'_, AppState>) -> Result<Vec<RewriteRule>> {
    state.app()?.rewrite_rules().map_err(text)
}

#[tauri::command]
pub async fn add_rewrite_rule(
    rule: RewriteRule,
    state: State<'_, AppState>,
) -> Result<Vec<RewriteRule>> {
    let app = state.app()?;
    app.add_rewrite_rule(&ACTOR, rule).map_err(text)?;
    app.rewrite_rules().map_err(text)
}

#[tauri::command]
pub async fn update_rewrite_rule(
    rule: RewriteRule,
    state: State<'_, AppState>,
) -> Result<Vec<RewriteRule>> {
    let app = state.app()?;
    app.update_rewrite_rule(&ACTOR, rule).map_err(text)?;
    app.rewrite_rules().map_err(text)
}

#[tauri::command]
pub async fn remove_rewrite_rule(
    id: String,
    state: State<'_, AppState>,
) -> Result<Vec<RewriteRule>> {
    let id = Uuid::parse_str(&id).map_err(|_| format!("`{id}` is not a valid rule id"))?;
    let app = state.app()?;
    app.remove_rewrite_rule(&ACTOR, id).map_err(text)?;
    app.rewrite_rules().map_err(text)
}

/// The upstream proxy without its password, or `None`.
#[tauri::command]
pub async fn upstream_proxy(state: State<'_, AppState>) -> Result<Option<String>> {
    Ok(state
        .app()?
        .upstream_proxy()
        .map_err(text)?
        .map(|u| u.to_string()))
}

/// Sets the upstream proxy for the project; an empty value clears it. It
/// applies the next time the proxy starts, and to Repeater sends at once.
#[tauri::command]
pub async fn set_upstream_proxy(url: String, state: State<'_, AppState>) -> Result<Option<String>> {
    let app = state.app()?;
    let value = Some(url.trim()).filter(|u| !u.is_empty());
    app.set_upstream_proxy(&ACTOR, value).map_err(text)?;
    Ok(app.upstream_proxy().map_err(text)?.map(|u| u.to_string()))
}
