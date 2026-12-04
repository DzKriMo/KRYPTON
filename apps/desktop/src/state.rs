use std::net::SocketAddr;
use std::sync::Mutex;

use krypton_application::Krypton;
use tauri::async_runtime::JoinHandle;
use tokio::sync::oneshot;

/// What the window has open. One project at a time.
#[derive(Default)]
pub struct AppState {
    project: Mutex<Option<Krypton>>,
    pub proxy: tokio::sync::Mutex<Option<RunningProxy>>,
}

pub struct RunningProxy {
    pub address: SocketAddr,
    /// CA fingerprint when HTTPS interception is on.
    pub intercept: Option<String>,
    pub stop: oneshot::Sender<()>,
    pub task: JoinHandle<std::io::Result<()>>,
}

impl AppState {
    /// The open project, or an error the UI can show.
    pub fn app(&self) -> Result<Krypton, String> {
        self.project
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| "No project is open.".to_string())
    }

    pub fn set_project(&self, app: Option<Krypton>) {
        *self.project.lock().unwrap_or_else(|e| e.into_inner()) = app;
    }
}
