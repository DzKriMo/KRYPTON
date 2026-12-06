//! Tauri commands for scanner findings (ADR 0018).

use krypton_application::PassiveScan;
use krypton_domain::{Finding, FindingQuery};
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
