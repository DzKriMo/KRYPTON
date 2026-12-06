//! `krypton findings`: what the scanner found (ADR 0018).

use std::path::Path;

use anyhow::{Context, Result, anyhow};
use krypton_domain::{Actor, Finding, FindingQuery};
use uuid::Uuid;

use crate::FindingsCommand;
use crate::commands::open;
use crate::output::timestamp;

fn line(f: &Finding) -> String {
    format!(
        "{}  {:<8} {:<9} {:<14} {:>4}x  {} {}  {}",
        f.id,
        f.severity.as_str(),
        f.confidence.as_str(),
        f.status.as_str(),
        f.count,
        f.host,
        f.location,
        f.title
    )
}

fn parse_id(text: &str) -> Result<Uuid> {
    Uuid::parse_str(text).with_context(|| format!("`{text}` is not a valid finding id"))
}

pub fn run(project: &Path, cmd: FindingsCommand) -> Result<()> {
    let app = open(project)?;
    match cmd {
        FindingsCommand::List {
            min_severity,
            status,
            host,
            check,
            limit,
            json,
        } => {
            let query = FindingQuery {
                min_severity: min_severity
                    .map(|s| s.parse())
                    .transpose()
                    .map_err(|e: String| anyhow!(e))?,
                status: status
                    .map(|s| s.parse())
                    .transpose()
                    .map_err(|e: String| anyhow!(e))?,
                host,
                check,
                limit,
                offset: 0,
            };
            let findings = app.findings(&query)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&findings)?);
                return Ok(());
            }
            if findings.is_empty() {
                println!("No findings.");
            }
            for f in &findings {
                println!("{}", line(f));
            }
        }
        FindingsCommand::Show { id } => {
            let f = app.finding(parse_id(&id)?)?;
            println!("{}", f.title);
            println!(
                "{} severity, {} confidence, {}; check {}",
                f.severity, f.confidence, f.status, f.check
            );
            println!("{} {}", f.host, f.location);
            println!(
                "seen {} times, first {}, last {}",
                f.count,
                timestamp(f.first_seen),
                timestamp(f.last_seen)
            );
            println!("\n{}\n", f.description);
            println!("Fix: {}\n", f.remediation);
            println!("Evidence:");
            for e in &f.evidence {
                let exchange = e.exchange.map(|x| x.to_string()).unwrap_or_default();
                println!("  {exchange} ({})", e.part);
                for l in e.snippet.lines() {
                    println!("    {l}");
                }
            }
            println!("\nTo reproduce:");
            for (i, step) in f.reproduction.iter().enumerate() {
                println!("  {}. {step}", i + 1);
            }
        }
        FindingsCommand::Mark { id, status } => {
            let status = status.parse().map_err(|e: String| anyhow!(e))?;
            let f = app.mark_finding(&Actor::Cli, parse_id(&id)?, status)?;
            println!("{}", line(&f));
        }
        FindingsCommand::Scan => {
            let scan = app.scan_history(&Actor::Cli)?;
            println!(
                "Checked {} exchanges; {} new findings.",
                scan.exchanges, scan.new_findings
            );
        }
    }
    Ok(())
}
