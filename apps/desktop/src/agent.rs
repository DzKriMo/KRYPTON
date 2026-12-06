//! Tauri commands for the agent workflow (ADR 0021): a person reviews and
//! decides on what AI clients propose.

use krypton_application::{PlanView, SurfaceSummary};
use krypton_domain::{Finding, Hypothesis};
use tauri::State;
use uuid::Uuid;

use crate::commands::{ACTOR, Result, text};
use crate::state::AppState;

fn id(what: &str, text: &str) -> Result<Uuid> {
    Uuid::parse_str(text).map_err(|_| format!("`{text}` is not a valid {what} id"))
}

#[tauri::command]
pub async fn surface_summary(state: State<'_, AppState>) -> Result<SurfaceSummary> {
    state.app()?.surface_summary().map_err(text)
}

#[tauri::command]
pub async fn test_plans(state: State<'_, AppState>) -> Result<Vec<PlanView>> {
    state.app()?.plans().map_err(text)
}

#[tauri::command]
pub async fn decide_plan(
    plan_id: String,
    approve: bool,
    state: State<'_, AppState>,
) -> Result<PlanView> {
    state
        .app()?
        .decide_plan(&ACTOR, id("plan", &plan_id)?, approve)
        .map_err(text)
}

#[tauri::command]
pub async fn hypotheses(state: State<'_, AppState>) -> Result<Vec<Hypothesis>> {
    state.app()?.hypotheses().map_err(text)
}

#[tauri::command]
pub async fn promote_hypothesis(
    hypothesis_id: String,
    severity: String,
    state: State<'_, AppState>,
) -> Result<Finding> {
    let severity = severity.parse()?;
    state
        .app()?
        .promote_hypothesis(&ACTOR, id("hypothesis", &hypothesis_id)?, severity)
        .map_err(text)
}
