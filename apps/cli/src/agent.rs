//! `krypton plans`, `krypton hypotheses` and `krypton surface`: where a
//! person reviews what an AI client proposed (ADR 0021).

use std::path::Path;

use anyhow::{Context, Result, anyhow};
use krypton_application::PlanView;
use krypton_domain::{Actor, Hypothesis, PlanStep};
use uuid::Uuid;

use crate::commands::open;
use crate::output::timestamp;
use crate::{HypothesesCommand, PlansCommand};

fn parse_id(what: &str, text: &str) -> Result<Uuid> {
    Uuid::parse_str(text).with_context(|| format!("`{text}` is not a valid {what} id"))
}

fn plan_line(p: &PlanView) -> String {
    let state = if p.expired {
        "expired".to_string()
    } else {
        p.plan.status.to_string()
    };
    format!(
        "{}  {:<9} {:>3} steps  {:>6}/{:<6} requests  {}  ({})",
        p.plan.id,
        state,
        p.plan.steps.len(),
        p.used_requests,
        p.plan.budget.max_requests,
        p.plan.title,
        p.plan.proposed_by
    )
}

fn print_plan(p: &PlanView) -> Result<()> {
    let plan = &p.plan;
    println!("{}", plan.title);
    println!(
        "{}, proposed by {} at {}",
        if p.expired {
            "expired".to_string()
        } else {
            plan.status.to_string()
        },
        plan.proposed_by,
        timestamp(plan.proposed_at)
    );
    if let (Some(by), Some(at)) = (&plan.decided_by, plan.decided_at) {
        println!("decided by {by} at {}", timestamp(at));
    }
    if let Some(at) = plan.expires_at {
        println!("approval ends {}", timestamp(at));
    }
    let b = &plan.budget;
    println!(
        "budget: {} requests ({} used), {} per second, {} at once, {} hours",
        b.max_requests, p.used_requests, b.requests_per_second, b.concurrency, b.hours
    );
    println!("\nWhy (the client's words):\n{}\n", plan.rationale);
    for (n, step) in plan.steps.iter().enumerate() {
        let run = plan.runs.iter().find(|r| r.step == n).map_or_else(
            || "not run".to_string(),
            |r| format!("ran as job {}", r.job),
        );
        println!("step {n}: {} ({run})", step.kind());
        let spec = match step {
            PlanStep::Crawl { spec } => serde_json::to_string_pretty(spec)?,
            PlanStep::Scan { spec } => serde_json::to_string_pretty(spec)?,
            PlanStep::Access { spec } => serde_json::to_string_pretty(spec)?,
        };
        for line in spec.lines() {
            println!("    {line}");
        }
    }
    Ok(())
}

pub fn plans(project: &Path, cmd: PlansCommand) -> Result<()> {
    let app = open(project)?;
    match cmd {
        PlansCommand::List => {
            let all = app.plans()?;
            if all.is_empty() {
                println!("No test plans.");
            }
            for p in &all {
                println!("{}", plan_line(p));
            }
        }
        PlansCommand::Show { id } => print_plan(&app.plan(parse_id("plan", &id)?)?)?,
        PlansCommand::Approve { id } => {
            let view = app.decide_plan(&Actor::Cli, parse_id("plan", &id)?, true)?;
            println!(
                "Approved. Its steps may run until {}, up to {} requests.",
                view.plan.expires_at.map(timestamp).unwrap_or_default(),
                view.plan.budget.max_requests
            );
        }
        PlansCommand::Reject { id } => {
            app.decide_plan(&Actor::Cli, parse_id("plan", &id)?, false)?;
            println!("Rejected.");
        }
    }
    Ok(())
}

fn hypothesis_line(h: &Hypothesis) -> String {
    format!(
        "{}  {:<9} {:<8} {} {}  {}  ({})",
        h.id,
        h.status.as_str(),
        h.class,
        h.host,
        h.location,
        h.title,
        h.author
    )
}

pub fn hypotheses(project: &Path, cmd: HypothesesCommand) -> Result<()> {
    let app = open(project)?;
    match cmd {
        HypothesesCommand::List => {
            let all = app.hypotheses()?;
            if all.is_empty() {
                println!("No hypotheses.");
            }
            for h in &all {
                println!("{}", hypothesis_line(h));
            }
        }
        HypothesesCommand::Show { id } => {
            let h = app.hypothesis(parse_id("hypothesis", &id)?)?;
            println!("{}", h.title);
            println!(
                "{} {} {}, recorded by {} at {}; not verified",
                h.status,
                h.host,
                h.location,
                h.author,
                timestamp(h.created_at)
            );
            println!("\n{}\n", h.reasoning);
            for note in &h.notes {
                println!("note: {note}");
            }
            for e in &h.evidence {
                println!("evidence: exchange {e}");
            }
            if let Some(f) = h.finding {
                println!("became finding {f}");
            }
        }
        HypothesesCommand::Promote { id, severity } => {
            let severity = severity.parse().map_err(|e: String| anyhow!(e))?;
            let finding =
                app.promote_hypothesis(&Actor::Cli, parse_id("hypothesis", &id)?, severity)?;
            println!("Finding {} recorded as confirmed.", finding.id);
        }
    }
    Ok(())
}

pub fn surface(project: &Path, json: bool) -> Result<()> {
    let app = open(project)?;
    let summary = app.surface_summary()?;
    if json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
        return Ok(());
    }
    if summary.hosts.is_empty() {
        println!("Nothing captured in scope yet.");
    }
    for host in &summary.hosts {
        let methods: Vec<String> = host
            .methods
            .iter()
            .map(|(m, n)| format!("{m} {n}"))
            .collect();
        println!(
            "{}  {} endpoints ({}), {} need auth, {} gave server errors",
            host.origin,
            host.endpoints,
            methods.join(", "),
            host.needs_auth,
            host.server_errors
        );
        for lead in &host.leads {
            println!("    {} {}", lead.method, lead.path);
            for reason in &lead.reasons {
                println!("        {reason}");
            }
        }
        if host.more_leads > 0 {
            println!("    and {} more", host.more_leads);
        }
    }
    let counts = |map: &std::collections::BTreeMap<String, u64>| -> String {
        if map.is_empty() {
            return "none".into();
        }
        map.iter()
            .map(|(k, v)| format!("{v} {k}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    println!(
        "\nfindings: {} ({} open)",
        counts(&summary.findings),
        summary.open_findings
    );
    println!("hypotheses: {}", counts(&summary.hypotheses));
    println!("test plans: {}", counts(&summary.plans));
    if !summary.roles.is_empty() {
        println!("roles: {}", summary.roles.join(", "));
    }
    Ok(())
}
