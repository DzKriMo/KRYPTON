//! Updating the app from GitHub releases (ADR 0013). Updates are only
//! offered when the build carries an updater public key, are checked and
//! installed only when the person asks, and are verified against that key
//! before anything is installed.

use serde::Serialize;
use tauri::AppHandle;
use tauri_plugin_updater::UpdaterExt;

use crate::commands::{Result, text};

const NOT_SET_UP: &str = "This build was made without update signing, so it cannot update \
     itself. Download new versions from https://github.com/DzKriMo/KRYPTON/releases.";

/// True if the build was configured with an updater key and endpoint.
pub fn configured(config: &tauri::Config) -> bool {
    config.plugins.0.contains_key("updater")
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub current_version: String,
    pub version: String,
    pub notes: Option<String>,
    pub date: Option<String>,
}

/// Looks for a newer release. `None` means this is the latest.
#[tauri::command]
pub async fn check_for_update(app: AppHandle) -> Result<Option<UpdateInfo>> {
    if !configured(app.config()) {
        return Err(NOT_SET_UP.into());
    }
    let update = app.updater().map_err(text)?.check().await.map_err(text)?;
    Ok(update.map(|u| UpdateInfo {
        current_version: u.current_version.clone(),
        version: u.version.clone(),
        notes: u.body.clone(),
        date: u.date.map(|d| d.to_string()),
    }))
}

/// Downloads the newer release, checks its signature, installs it and
/// restarts the app.
#[tauri::command]
pub async fn install_update(app: AppHandle) -> Result<()> {
    if !configured(app.config()) {
        return Err(NOT_SET_UP.into());
    }
    let update = app
        .updater()
        .map_err(text)?
        .check()
        .await
        .map_err(text)?
        .ok_or("There is no newer release.")?;
    update
        .download_and_install(|_, _| {}, || {})
        .await
        .map_err(text)?;
    app.restart()
}
