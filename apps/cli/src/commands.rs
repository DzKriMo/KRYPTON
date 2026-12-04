use std::path::Path;
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use krypton_application::{Krypton, MessagePart, Redaction};
use krypton_domain::{Actor, AuditEvent, AuditOutcome, ExchangeId, TrafficQuery};
use krypton_proxy::{Proxy, ProxyConfig};
use krypton_scope::{HostMatcher, PathPrefix, RuleAction, Scheme, ScopeRule, Verdict};

use crate::output::{audit_line, exchange_line, timestamp};
use crate::{ActionArg, AddRuleArgs, ProxyArgs, ScopeCommand, TrafficCommand};

fn open(project: &Path) -> Result<Krypton> {
    Krypton::open(project).with_context(|| {
        format!(
            "could not open a project in {} (create one with `krypton init` or pass --project)",
            project.display()
        )
    })
}

pub fn init(dir: &Path, name: Option<String>) -> Result<()> {
    let name = match name {
        Some(name) => name,
        None => std::path::absolute(dir)?
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .context("cannot derive a project name from the directory; pass --name")?,
    };
    let app = Krypton::init(dir, &name, &Actor::Cli)?;
    let project = app.project()?;
    println!("Created project `{}` in {}", project.name, dir.display());
    println!();
    println!("Next steps:");
    println!("  krypton scope add include --domain example.com");
    println!("  krypton proxy");
    Ok(())
}

pub fn status(project: &Path) -> Result<()> {
    let overview = open(project)?.overview()?;
    println!("Project     {}", overview.project.name);
    println!("Id          {}", overview.project.id);
    println!("Location    {}", overview.path.display());
    println!("Created     {} UTC", timestamp(overview.project.created_at));
    println!("Schema      v{}", overview.project.schema_version);
    println!(
        "Scope       {} rule(s), policy version {}",
        overview.scope_rules, overview.scope_version
    );
    println!(
        "Traffic     {} exchange(s), {} in scope",
        overview.exchanges, overview.in_scope_exchanges
    );
    Ok(())
}

pub fn scope(project: &Path, command: ScopeCommand) -> Result<()> {
    let app = open(project)?;
    match command {
        ScopeCommand::List => {
            let policy = app.scope()?;
            if policy.rules().is_empty() {
                println!("No scope rules. Nothing is in scope until an include rule is added.");
                return Ok(());
            }
            println!("Policy version {}", policy.version());
            for rule in policy.rules() {
                println!("{}  {rule}", rule.id);
            }
        }
        ScopeCommand::Add(args) => {
            let rule = build_rule(args)?;
            let id = rule.id;
            let text = rule.to_string();
            let version = app.add_scope_rule(&Actor::Cli, rule)?;
            println!("Added {id}: {text}");
            println!("Policy version {version}");
        }
        ScopeCommand::Remove { id } => {
            let version = app.remove_scope_rule(&Actor::Cli, id)?;
            println!("Removed {id}");
            println!("Policy version {version}");
        }
        ScopeCommand::Check { url, from } => {
            let decision = match from {
                Some(from) => app.check_redirect(&from, &url)?,
                None => app.check_target(&url)?,
            };
            let verdict = match decision.verdict {
                Verdict::InScope => "IN SCOPE",
                Verdict::Excluded => "EXCLUDED",
                Verdict::NotIncluded => "NOT IN SCOPE",
            };
            println!("{verdict}  {}", decision.target);
            println!("{}", decision.explanation);
        }
    }
    Ok(())
}

fn build_rule(args: AddRuleArgs) -> Result<ScopeRule> {
    let host = match (args.host.host, args.host.domain, args.host.ip) {
        (Some(h), _, _) => HostMatcher::exact(&h)?,
        (_, Some(d), _) => HostMatcher::domain(&d)?,
        (_, _, Some(ip)) => HostMatcher::network(&ip)?,
        _ => bail!("one of --host, --domain or --ip is required"),
    };
    let action = match args.action {
        ActionArg::Include => RuleAction::Include,
        ActionArg::Exclude => RuleAction::Exclude,
    };
    let mut rule = ScopeRule::new(action, host);
    if let Some(scheme) = args.scheme {
        rule = rule.with_scheme(Scheme::from_str(&scheme)?);
    }
    if let Some(port) = args.port {
        rule = rule.with_port(port)?;
    }
    if let Some(path) = args.path {
        rule = rule.with_path(PathPrefix::parse(&path)?);
    }
    Ok(rule)
}

pub fn proxy(project: &Path, args: ProxyArgs) -> Result<()> {
    if !args.listen.ip().is_loopback() && !args.allow_remote {
        bail!(
            "{} is not a loopback address; pass --allow-remote if other machines should be able to use this proxy",
            args.listen
        );
    }
    let app = open(project)?;
    let config = ProxyConfig {
        listen: args.listen,
        max_capture_bytes: args.max_capture_bytes,
        ..ProxyConfig::default()
    };

    let runtime = tokio::runtime::Runtime::new()?;
    runtime.block_on(async {
        let proxy = Proxy::bind(config, app.capture_sink())
            .await
            .with_context(|| format!("could not listen on {}", args.listen))?;
        let addr = proxy.local_addr()?;
        app.audit(
            AuditEvent::now(&Actor::Cli, "proxy.start", AuditOutcome::Allowed)
                .with_target(addr.to_string()),
        )?;
        println!("Proxy listening on http://{addr}");
        println!("HTTPS is tunnelled but not inspected yet. Press Ctrl+C to stop.");

        proxy
            .run(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await?;

        app.audit(
            AuditEvent::now(&Actor::Cli, "proxy.stop", AuditOutcome::Allowed)
                .with_target(addr.to_string()),
        )?;
        Ok(())
    })
}

pub fn traffic(project: &Path, command: TrafficCommand) -> Result<()> {
    let app = open(project)?;
    match command {
        TrafficCommand::List(filter) => {
            let records = app.search_traffic(&TrafficQuery {
                host: filter.host,
                method: filter.method,
                status: filter.status,
                url_contains: filter.search,
                in_scope_only: filter.in_scope,
                limit: filter.limit,
                offset: filter.offset,
            })?;
            if records.is_empty() {
                println!("No matching traffic.");
            }
            for record in &records {
                println!("{}", exchange_line(record));
            }
        }
        TrafficCommand::Show { id, reveal } => {
            let id = ExchangeId::from_str(&id)
                .with_context(|| format!("`{id}` is not a valid exchange id"))?;
            let record = app.exchange(id)?;
            let redaction = if reveal {
                Redaction::Reveal
            } else {
                Redaction::Redact
            };
            println!("{}", exchange_line(&record));
            println!(
                "Scope: {}",
                if record.in_scope {
                    "in scope"
                } else {
                    "out of scope"
                }
            );
            if let Some(ms) = record.duration_ms {
                println!("Duration: {ms} ms");
            }
            for part in [MessagePart::Request, MessagePart::Response] {
                let label = match part {
                    MessagePart::Request => "request",
                    MessagePart::Response => "response",
                };
                println!();
                match app.message(&Actor::Cli, id, part, redaction)? {
                    None => println!("--- no {label} recorded ---"),
                    Some(view) => {
                        let mut heading = format!("--- {label}, {} bytes", view.total_len);
                        if view.truncated {
                            heading.push_str(&format!(", first {} stored", view.bytes.len()));
                        }
                        if view.redacted_headers > 0 {
                            heading.push_str(&format!(
                                ", {} header(s) redacted, use --reveal to show",
                                view.redacted_headers
                            ));
                        }
                        println!("{heading} ---");
                        println!("{}", String::from_utf8_lossy(&view.bytes));
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn audit(project: &Path, limit: u32) -> Result<()> {
    let events = open(project)?.audit_log(limit, 0)?;
    if events.is_empty() {
        println!("The audit log is empty.");
    }
    for event in &events {
        println!("{}", audit_line(event));
    }
    Ok(())
}

pub fn mcp_stdio(project: &Path) -> Result<()> {
    let app = open(project)?;
    krypton_mcp_server::serve_stdio(app)?;
    Ok(())
}
