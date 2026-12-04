//! Tauri commands for the Repeater workspace, project variables and
//! response diff (ADR 0008). Thin wrappers over the application layer.

use krypton_application::codec::{self, Edit, Inspection};
use krypton_application::{
    Comparison, DiffSide, MessagePart, NewTab, Redaction, RepeaterWorkspace,
};
use krypton_domain::{RepeaterCollection, RepeaterTab, Variable};
use serde::{Deserialize, Serialize};
use tauri::State;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::commands::{ACTOR, Result, parse_id, text};
use crate::state::AppState;
use crate::views::ExchangeSummary;

fn parse_uuid(id: &str) -> Result<Uuid> {
    Uuid::parse_str(id).map_err(|_| format!("`{id}` is not a valid id"))
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TabView {
    pub id: String,
    pub collection: Option<String>,
    pub name: String,
    pub target: String,
    pub request: String,
    pub raw: bool,
    pub use_variables: bool,
    pub parent: Option<String>,
    pub open: bool,
    pub position: u32,
    /// Ignored when saving; the app sets it.
    #[serde(default)]
    pub updated_at: String,
}

impl From<RepeaterTab> for TabView {
    fn from(t: RepeaterTab) -> Self {
        Self {
            id: t.id.to_string(),
            collection: t.collection.map(|c| c.to_string()),
            name: t.name,
            target: t.target,
            request: t.request,
            raw: t.raw,
            use_variables: t.use_variables,
            parent: t.parent.map(|p| p.to_string()),
            open: t.open,
            position: t.position,
            updated_at: t.updated_at.format(&Rfc3339).unwrap_or_default(),
        }
    }
}

impl TryFrom<TabView> for RepeaterTab {
    type Error = String;

    fn try_from(t: TabView) -> Result<Self> {
        Ok(Self {
            id: parse_uuid(&t.id)?,
            collection: t.collection.as_deref().map(parse_uuid).transpose()?,
            name: t.name,
            target: t.target,
            request: t.request,
            raw: t.raw,
            use_variables: t.use_variables,
            parent: t.parent.as_deref().map(parse_id).transpose()?,
            open: t.open,
            position: t.position,
            updated_at: time::OffsetDateTime::now_utc(),
        })
    }
}

#[derive(Serialize)]
pub struct CollectionView {
    pub id: String,
    pub name: String,
}

impl From<RepeaterCollection> for CollectionView {
    fn from(c: RepeaterCollection) -> Self {
        Self {
            id: c.id.to_string(),
            name: c.name,
        }
    }
}

#[derive(Serialize)]
pub struct WorkspaceView {
    pub collections: Vec<CollectionView>,
    pub tabs: Vec<TabView>,
}

impl From<RepeaterWorkspace> for WorkspaceView {
    fn from(w: RepeaterWorkspace) -> Self {
        Self {
            collections: w.collections.into_iter().map(Into::into).collect(),
            tabs: w.tabs.into_iter().map(Into::into).collect(),
        }
    }
}

// Tabs and collections -------------------------------------------------------

#[tauri::command]
pub async fn repeater_workspace(state: State<'_, AppState>) -> Result<WorkspaceView> {
    Ok(state.app()?.repeater_workspace().map_err(text)?.into())
}

#[tauri::command]
pub async fn new_repeater_tab(
    target: String,
    request: String,
    parent: Option<String>,
    state: State<'_, AppState>,
) -> Result<TabView> {
    let tab = state
        .app()?
        .new_repeater_tab(NewTab {
            name: None,
            target,
            request,
            parent: parent.as_deref().map(parse_id).transpose()?,
        })
        .map_err(text)?;
    Ok(tab.into())
}

#[tauri::command]
pub async fn save_repeater_tab(tab: TabView, state: State<'_, AppState>) -> Result<TabView> {
    let saved = state
        .app()?
        .save_repeater_tab(tab.try_into()?)
        .map_err(text)?;
    Ok(saved.into())
}

#[tauri::command]
pub async fn close_repeater_tab(id: String, state: State<'_, AppState>) -> Result<()> {
    state
        .app()?
        .close_repeater_tab(parse_uuid(&id)?)
        .map_err(text)
}

#[tauri::command]
pub async fn open_repeater_tab(id: String, state: State<'_, AppState>) -> Result<TabView> {
    Ok(state
        .app()?
        .open_repeater_tab(parse_uuid(&id)?)
        .map_err(text)?
        .into())
}

#[tauri::command]
pub async fn delete_repeater_tab(id: String, state: State<'_, AppState>) -> Result<()> {
    state
        .app()?
        .delete_repeater_tab(parse_uuid(&id)?)
        .map_err(text)
}

#[tauri::command]
pub async fn repeater_history(
    id: String,
    state: State<'_, AppState>,
) -> Result<Vec<ExchangeSummary>> {
    let records = state
        .app()?
        .repeater_history(parse_uuid(&id)?)
        .map_err(text)?;
    Ok(records.iter().map(ExchangeSummary::from).collect())
}

#[tauri::command]
pub async fn create_repeater_collection(
    name: String,
    state: State<'_, AppState>,
) -> Result<CollectionView> {
    Ok(state
        .app()?
        .create_repeater_collection(&name)
        .map_err(text)?
        .into())
}

#[tauri::command]
pub async fn rename_repeater_collection(
    id: String,
    name: String,
    state: State<'_, AppState>,
) -> Result<()> {
    state
        .app()?
        .rename_repeater_collection(parse_uuid(&id)?, &name)
        .map_err(text)
}

#[tauri::command]
pub async fn delete_repeater_collection(id: String, state: State<'_, AppState>) -> Result<()> {
    state
        .app()?
        .delete_repeater_collection(parse_uuid(&id)?)
        .map_err(text)
}

// Variables ------------------------------------------------------------------

#[tauri::command]
pub async fn variables(state: State<'_, AppState>) -> Result<Vec<Variable>> {
    state.app()?.variables(&ACTOR).map_err(text)
}

#[tauri::command]
pub async fn set_variable(
    name: String,
    value: String,
    state: State<'_, AppState>,
) -> Result<Vec<Variable>> {
    let app = state.app()?;
    app.set_variable(&ACTOR, name.trim(), &value)
        .map_err(text)?;
    app.variables(&ACTOR).map_err(text)
}

#[tauri::command]
pub async fn remove_variable(name: String, state: State<'_, AppState>) -> Result<Vec<Variable>> {
    let app = state.app()?;
    app.remove_variable(&ACTOR, &name).map_err(text)?;
    app.variables(&ACTOR).map_err(text)
}

// Inspector ------------------------------------------------------------------

/// Reads raw message text into parts. Sent as the codec shapes it
/// (snake_case field names).
#[tauri::command]
pub async fn inspect_message(text: String) -> Inspection {
    codec::inspect(&text, time::OffsetDateTime::now_utc())
}

/// Applies one Inspector edit and returns the new raw text.
#[tauri::command]
pub async fn apply_inspector_edit(text: String, edit: Edit, update_length: bool) -> Result<String> {
    codec::apply(&text, &edit, update_length).map_err(crate::commands::text)
}

// Diff -----------------------------------------------------------------------

/// Compares the same part of two exchanges. Revealing credential headers
/// is audited by the application layer.
#[tauri::command]
pub async fn compare_exchanges(
    left: String,
    right: String,
    part: String,
    reveal: bool,
    state: State<'_, AppState>,
) -> Result<Comparison> {
    // Sent as the application shapes it (snake_case field names).
    let part = match part.as_str() {
        "request" => MessagePart::Request,
        "response" => MessagePart::Response,
        other => return Err(format!("unknown part `{other}`")),
    };
    let side = |id: &str| -> Result<DiffSide> {
        Ok(DiffSide {
            exchange: parse_id(id)?,
            part,
        })
    };
    let redaction = if reveal {
        Redaction::Reveal
    } else {
        Redaction::Redact
    };
    state
        .app()?
        .compare(&ACTOR, side(&left)?, side(&right)?, redaction)
        .map_err(text)
}
