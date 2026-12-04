use std::net::SocketAddr;
use std::sync::Mutex;

use krypton_application::{InterceptSession, Krypton, WebSocketRegistry};
use tauri::async_runtime::JoinHandle;
use tokio::sync::oneshot;

/// What the window has open. One project at a time.
#[derive(Default)]
pub struct AppState {
    project: Mutex<Option<(Krypton, InterceptSession)>>,
    pub proxy: tokio::sync::Mutex<Option<RunningProxy>>,
}

pub struct RunningProxy {
    pub address: SocketAddr,
    /// CA fingerprint when HTTPS interception is on.
    pub intercept: Option<String>,
    /// Live WebSocket connections, for sending messages into them.
    pub websockets: WebSocketRegistry,
    pub stop: oneshot::Sender<()>,
    pub task: JoinHandle<std::io::Result<()>>,
}

impl AppState {
    /// The open project, or an error the UI can show.
    pub fn app(&self) -> Result<Krypton, String> {
        self.open().map(|(app, _)| app)
    }

    /// The interception session of the open project.
    pub fn intercept(&self) -> Result<InterceptSession, String> {
        self.open().map(|(_, session)| session)
    }

    fn open(&self) -> Result<(Krypton, InterceptSession), String> {
        self.project
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| "No project is open.".to_string())
    }

    /// Opens a project with a fresh interception session, or closes it.
    pub fn set_project(&self, app: Option<Krypton>) {
        let opened = app.map(|app| {
            let session = app.intercept_session();
            (app, session)
        });
        let previous = std::mem::replace(
            &mut *self.project.lock().unwrap_or_else(|e| e.into_inner()),
            opened,
        );
        // Requests still held by the old project's session are released
        // rather than left hanging.
        if let Some((_, session)) = previous {
            session.controller().set_enabled(false);
        }
    }
}
