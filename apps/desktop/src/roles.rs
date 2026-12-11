//! Tauri commands for roles (ADR 0016). Session cookies and values are
//! sent to the page as names only, unless revealed, which is audited.

use krypton_application::{MessagePart, Redaction};
use krypton_domain::{LoginMacro, Relogin, Role, RoleDefinition};
use tauri::State;

use crate::commands::{ACTOR, Result, parse_id, text};
use crate::state::AppState;

const HIDDEN: &str = "(hidden)";

fn masked(mut role: Role) -> Role {
    for value in role.state.cookies.values_mut() {
        *value = HIDDEN.into();
    }
    for value in role.state.values.values_mut() {
        *value = HIDDEN.into();
    }
    role
}

#[tauri::command]
pub async fn roles(state: State<'_, AppState>) -> Result<Vec<Role>> {
    Ok(state
        .app()?
        .roles(&ACTOR)
        .map_err(text)?
        .into_iter()
        .map(masked)
        .collect())
}

#[tauri::command]
pub async fn save_role(definition: RoleDefinition, state: State<'_, AppState>) -> Result<Role> {
    state
        .app()?
        .save_role(&ACTOR, definition)
        .map(masked)
        .map_err(text)
}

#[tauri::command]
pub async fn remove_role(name: String, state: State<'_, AppState>) -> Result<()> {
    state.app()?.remove_role(&ACTOR, &name).map_err(text)
}

#[tauri::command]
pub async fn login_role(name: String, state: State<'_, AppState>) -> Result<Role> {
    let app = state.app()?;
    let options = app.client_options().map_err(text)?;
    app.login_role(&ACTOR, &name, &options)
        .await
        .map(masked)
        .map_err(text)
}

#[tauri::command]
pub async fn clear_role(name: String, state: State<'_, AppState>) -> Result<Role> {
    state
        .app()?
        .clear_role_session(&ACTOR, &name)
        .map(masked)
        .map_err(text)
}

#[tauri::command]
pub async fn reveal_role(name: String, state: State<'_, AppState>) -> Result<Role> {
    state.app()?.reveal_role(&ACTOR, &name).map_err(text)
}

/// Makes a captured request the role's login, creating the role if
/// needed. Reading the request unredacted is audited.
#[tauri::command]
pub async fn role_login_from(
    name: String,
    exchange: String,
    state: State<'_, AppState>,
) -> Result<Role> {
    let app = state.app()?;
    let id = parse_id(&exchange)?;
    let record = app.exchange(id).map_err(text)?;
    let message = app
        .message(&ACTOR, id, MessagePart::Request, Redaction::Reveal)
        .map_err(text)?
        .ok_or("that exchange has no stored request")?;
    let scheme = if record.url.starts_with("https://") {
        "https"
    } else {
        "http"
    };
    let login = LoginMacro {
        target: format!("{scheme}://{}:{}", record.host, record.port),
        request: String::from_utf8_lossy(&message.bytes).into_owned(),
        raw: false,
        prepare: None,
    };
    let definition = match app.role(&ACTOR, &name) {
        // A first request set up before is kept with the new login.
        Ok(role) => RoleDefinition {
            login: Some(LoginMacro {
                prepare: role
                    .definition
                    .login
                    .as_ref()
                    .and_then(|l| l.prepare.clone()),
                ..login
            }),
            ..role.definition
        },
        Err(_) => RoleDefinition {
            name,
            headers: Vec::new(),
            login: Some(login),
            extract: Vec::new(),
            relogin: Relogin::default(),
        },
    };
    app.save_role(&ACTOR, definition).map(masked).map_err(text)
}
