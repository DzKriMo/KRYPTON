//! `krypton roles`: named users to send requests as (ADR 0016).

use std::path::Path;

use anyhow::{Context, Result};
use krypton_application::{MessagePart, Redaction};
use krypton_domain::{Actor, LoginMacro, Relogin, Role, RoleDefinition};

use crate::RolesCommand;
use crate::commands::{open, parse_exchange_id};
use crate::output::timestamp;

const HIDDEN: &str = "(hidden; use --reveal)";

fn print_role(role: &Role, reveal: bool) {
    let d = &role.definition;
    println!("{}", d.name);
    for header in &d.headers {
        println!("  header   {header}");
    }
    match &d.login {
        Some(login) => println!(
            "  login    {} {}",
            login.target,
            login.request.lines().next().unwrap_or_default()
        ),
        None => println!("  login    none"),
    }
    for e in &d.extract {
        println!("  extract  {} from {:?}", e.name, e.from);
    }
    println!("  relogin  on status {:?}", d.relogin.statuses);
    let s = &role.state;
    match s.logged_in_at {
        Some(at) => println!("  logged in {}", timestamp(at)),
        None => println!("  not logged in"),
    }
    for (name, value) in &s.cookies {
        println!("  cookie   {name}={}", if reveal { value } else { HIDDEN });
    }
    for (name, value) in &s.values {
        println!("  value    {name}={}", if reveal { value } else { HIDDEN });
    }
}

pub fn run(project: &Path, cmd: RolesCommand) -> Result<()> {
    let app = open(project)?;
    let actor = Actor::Cli;
    match cmd {
        RolesCommand::List => {
            let roles = app.roles(&actor)?;
            if roles.is_empty() {
                println!("No roles yet.");
            }
            for role in &roles {
                let login = if role.definition.login.is_some() {
                    "login"
                } else {
                    "no login"
                };
                let state = role.state.logged_in_at.map_or_else(
                    || "not logged in".to_string(),
                    |at| format!("logged in {}", timestamp(at)),
                );
                println!(
                    "{:<20} {:>2} headers  {login:<8}  {state}",
                    role.definition.name,
                    role.definition.headers.len()
                );
            }
        }
        RolesCommand::Show { name, reveal } => {
            let role = if reveal {
                app.reveal_role(&actor, &name)?
            } else {
                app.role(&actor, &name)?
            };
            print_role(&role, reveal);
        }
        RolesCommand::New { name, header } => {
            let definition = match app.role(&actor, &name) {
                Ok(role) => RoleDefinition {
                    headers: header,
                    ..role.definition
                },
                Err(_) => RoleDefinition {
                    name,
                    headers: header,
                    login: None,
                    extract: Vec::new(),
                    relogin: Relogin::default(),
                },
            };
            print_role(&app.save_role(&actor, definition)?, false);
        }
        RolesCommand::Set { file } => {
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("could not read {}", file.display()))?;
            let definition: RoleDefinition = serde_json::from_str(&text)
                .with_context(|| format!("{} is not a valid role definition", file.display()))?;
            print_role(&app.save_role(&actor, definition)?, false);
        }
        RolesCommand::LoginFrom { name, exchange } => {
            let id = parse_exchange_id(&exchange)?;
            let record = app.exchange(id)?;
            // The login needs the real request; reading it is audited.
            let message = app
                .message(&actor, id, MessagePart::Request, Redaction::Reveal)?
                .context("that exchange has no stored request")?;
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
            let definition = match app.role(&actor, &name) {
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
            print_role(&app.save_role(&actor, definition)?, false);
        }
        RolesCommand::Login { name } => {
            let options = app.client_options()?;
            let runtime = tokio::runtime::Runtime::new()?;
            let role = runtime.block_on(app.login_role(&actor, &name, &options))?;
            print_role(&role, false);
        }
        RolesCommand::Clear { name } => print_role(&app.clear_role_session(&actor, &name)?, false),
        RolesCommand::Remove { name } => {
            app.remove_role(&actor, &name)?;
            println!("Removed {name}.");
        }
    }
    Ok(())
}
