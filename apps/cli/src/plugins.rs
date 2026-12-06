//! `krypton plugins` (ADR 0026).

use std::path::Path;

use anyhow::{Context, Result};
use krypton_application::{Krypton, PluginManifest, PluginPermission};
use krypton_domain::Actor;

use crate::PluginsCommand;
use crate::commands::open;

fn permission_name(p: &PluginPermission) -> String {
    serde_json::to_string(p)
        .unwrap_or_default()
        .trim_matches('"')
        .to_string()
}

fn print_manifest(m: &PluginManifest) {
    println!("{} {} ({})", m.name, m.version, m.id);
    println!("{}", m.description);
    println!("by {}, {}", m.author, m.license);
    println!(
        "limits: {} fuel per exchange, {} MiB of memory",
        m.limits.fuel, m.limits.memory_mb
    );
    if m.permissions.is_empty() {
        println!("asks to see: nothing but the URL, method and status");
    } else {
        println!("asks to see:");
        for p in &m.permissions {
            println!("  {:<14} {}", permission_name(p), p.describe());
        }
    }
}

pub fn run(project: &Path, cmd: PluginsCommand) -> Result<()> {
    if let PluginsCommand::Inspect { dir } = &cmd {
        print_manifest(&Krypton::inspect_plugin(dir)?);
        return Ok(());
    }
    let app = open(project)?;
    match cmd {
        PluginsCommand::Inspect { .. } => unreachable!("handled above"),
        PluginsCommand::List => {
            let all = app.plugins()?;
            if all.is_empty() {
                println!("No plugins installed.");
            }
            for p in all {
                println!(
                    "{:<24} {:<10} {:<9} {}  (sees: {})",
                    p.manifest.id,
                    p.manifest.version,
                    if p.enabled { "on" } else { "off" },
                    p.manifest.name,
                    if p.manifest.permissions.is_empty() {
                        "nothing".into()
                    } else {
                        p.manifest
                            .permissions
                            .iter()
                            .map(permission_name)
                            .collect::<Vec<_>>()
                            .join(", ")
                    }
                );
            }
        }
        PluginsCommand::Install { dir, grant } => {
            let grant = grant
                .iter()
                .filter(|g| !g.trim().is_empty())
                .map(|g| {
                    serde_json::from_value::<PluginPermission>(serde_json::Value::String(
                        g.trim().to_string(),
                    ))
                    .with_context(|| format!("`{g}` is not a permission"))
                })
                .collect::<Result<Vec<_>>>()?;
            let info = app.install_plugin(&Actor::Cli, &dir, &grant)?;
            println!(
                "Installed {} {}. It runs on in-scope traffic as it is captured.",
                info.manifest.name, info.manifest.version
            );
        }
        PluginsCommand::Enable { id } => {
            app.set_plugin_enabled(&Actor::Cli, &id, true)?;
            println!("{id} is on.");
        }
        PluginsCommand::Disable { id } => {
            app.set_plugin_enabled(&Actor::Cli, &id, false)?;
            println!("{id} is off.");
        }
        PluginsCommand::Remove { id } => {
            app.remove_plugin(&Actor::Cli, &id)?;
            println!("{id} removed. Its findings stay.");
        }
    }
    Ok(())
}
