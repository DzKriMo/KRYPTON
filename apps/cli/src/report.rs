//! `krypton report` and `krypton project`: what leaves the project, and
//! the redaction on the way out (ADR 0022).

use std::path::Path;

use anyhow::{Result, anyhow};
use krypton_application::{
    ExportOptions, Krypton, Redactor, ReportOptions, render_html, render_markdown,
};
use krypton_domain::Actor;

use crate::commands::open;
use crate::{ProjectCommand, ReportArgs, ReportFormat};

fn redactor(patterns: &[String], reveal: bool) -> Result<Redactor> {
    if reveal {
        eprintln!("Warning: nothing is redacted; the output may contain credentials.");
        return Ok(Redactor::none());
    }
    Ok(Redactor::new(patterns)?)
}

pub fn report(project: &Path, args: ReportArgs) -> Result<()> {
    let app = open(project)?;
    let options = ReportOptions {
        min_severity: args
            .min_severity
            .map(|s| s.parse())
            .transpose()
            .map_err(|e: String| anyhow!(e))?,
        statuses: args
            .status
            .iter()
            .map(|s| s.parse())
            .collect::<Result<_, String>>()
            .map_err(|e| anyhow!(e))?,
        host: args.host,
        include_messages: args.messages,
        redactor: redactor(&args.redact, args.reveal)?,
    };
    let report = app.report(&Actor::Cli, &options)?;
    let text = match args.format {
        ReportFormat::Md => render_markdown(&report),
        ReportFormat::Html => render_html(&report),
        ReportFormat::Json => serde_json::to_string_pretty(&report)?,
    };
    match args.out {
        Some(path) => {
            std::fs::write(&path, text)?;
            eprintln!(
                "Wrote {} findings to {}.",
                report.findings.len(),
                path.display()
            );
        }
        None => print!("{text}"),
    }
    Ok(())
}

pub fn project(project: &Path, cmd: ProjectCommand) -> Result<()> {
    match cmd {
        ProjectCommand::Export {
            dir,
            in_scope_only,
            redact,
            reveal,
        } => {
            let app = open(project)?;
            let manifest = app.export_project(
                &Actor::Cli,
                &dir,
                &ExportOptions {
                    redactor: redactor(&redact, reveal)?,
                    in_scope_only,
                },
            )?;
            println!(
                "Exported {} exchanges, {} findings and {} hypotheses to {}{}.",
                manifest.exchanges,
                manifest.findings,
                manifest.hypotheses,
                dir.display(),
                if manifest.redacted {
                    ", redacted"
                } else {
                    ", NOT redacted"
                }
            );
            println!("{}", manifest.not_exported);
        }
        ProjectCommand::Import { export, dest, name } => {
            let (app, manifest) =
                Krypton::import_project(&Actor::Cli, &export, &dest, name.as_deref())?;
            let overview = app.overview()?;
            println!(
                "Created project {} at {} with {} exchanges from the export of {}.",
                overview.project.name,
                dest.display(),
                overview.exchanges,
                manifest.project
            );
        }
    }
    Ok(())
}
