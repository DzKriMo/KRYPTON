//! `krypton history`: retention (ADR 0024).

use std::path::Path;

use anyhow::{Result, bail};
use krypton_application::RetentionPolicy;
use krypton_domain::Actor;

use crate::commands::open;
use crate::{HistoryCommand, RetentionArgs};

fn policy(args: RetentionArgs) -> Option<RetentionPolicy> {
    let p = RetentionPolicy {
        max_age_days: args.max_age_days,
        out_of_scope_days: args.out_of_scope_days,
        max_exchanges: args.max_exchanges,
    };
    (p != RetentionPolicy::default()).then_some(p)
}

fn size(bytes: u64) -> String {
    match bytes {
        b if b >= 1 << 30 => format!("{:.1} GiB", b as f64 / f64::from(1u32 << 30)),
        b if b >= 1 << 20 => format!("{:.1} MiB", b as f64 / f64::from(1u32 << 20)),
        b if b >= 1 << 10 => format!("{:.1} KiB", b as f64 / 1024.0),
        b => format!("{b} bytes"),
    }
}

pub fn run(project: &Path, cmd: HistoryCommand) -> Result<()> {
    let app = open(project)?;
    match cmd {
        HistoryCommand::Retention { limits, clear } => {
            if clear {
                app.set_retention_policy(&Actor::Cli, None)?;
                println!("History is kept until you remove it.");
            } else if let Some(p) = policy(limits) {
                app.set_retention_policy(&Actor::Cli, Some(p))?;
                println!(
                    "Policy set: {}. A running proxy applies it every hour; `krypton history prune` applies it now.",
                    p.describe()
                );
            } else {
                match app.retention_policy()? {
                    Some(p) => println!("{}.", p.describe()),
                    None => println!("No policy: history is kept until you remove it."),
                }
            }
        }
        HistoryCommand::Prune { limits, dry_run } => {
            let Some(p) = policy(limits).or(app.retention_policy()?) else {
                bail!(
                    "give limits such as --max-age-days 30, or set a policy with `krypton history retention`"
                );
            };
            let s = app.prune_history(&Actor::Cli, &p, dry_run)?;
            let verb = if dry_run { "Would remove" } else { "Removed" };
            println!(
                "{verb} {} exchanges and {} stray files, {}; {} kept as evidence or in Repeater.",
                s.exchanges,
                s.stray_files,
                size(s.bytes),
                s.kept
            );
        }
    }
    Ok(())
}
