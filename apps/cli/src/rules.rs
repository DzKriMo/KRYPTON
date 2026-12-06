//! `krypton rules`: match-and-replace rules for proxied traffic.

use std::path::Path;

use anyhow::{Result, anyhow};
use krypton_domain::{Actor, RewriteAction, RewriteRule, RuleTarget};

use crate::commands::open;
use crate::{AddRewriteArgs, RuleTargetArg, RulesCommand};

fn describe(action: &RewriteAction) -> String {
    let kind = |regex: bool| if regex { "regex" } else { "text" };
    match action {
        RewriteAction::ReplaceInHead {
            pattern,
            replacement,
            regex,
        } => format!("head ({}): {pattern}  becomes  {replacement}", kind(*regex)),
        RewriteAction::ReplaceInBody {
            pattern,
            replacement,
            regex,
        } => format!("body ({}): {pattern}  becomes  {replacement}", kind(*regex)),
        RewriteAction::SetHeader { name, value } => format!("set header {name}: {value}"),
        RewriteAction::RemoveHeader { name } => format!("remove header {name}"),
    }
}

fn pair(values: Vec<String>) -> (String, String) {
    let mut values = values.into_iter();
    (
        values.next().unwrap_or_default(),
        values.next().unwrap_or_default(),
    )
}

fn action(args: &mut AddRewriteArgs) -> Result<RewriteAction> {
    let a = &mut args.action;
    if let Some(values) = a.replace_head.take() {
        let (pattern, replacement) = pair(values);
        return Ok(RewriteAction::ReplaceInHead {
            pattern,
            replacement,
            regex: args.regex,
        });
    }
    if let Some(values) = a.replace_body.take() {
        let (pattern, replacement) = pair(values);
        return Ok(RewriteAction::ReplaceInBody {
            pattern,
            replacement,
            regex: args.regex,
        });
    }
    if let Some(values) = a.set_header.take() {
        let (name, value) = pair(values);
        return Ok(RewriteAction::SetHeader { name, value });
    }
    if let Some(name) = a.remove_header.take() {
        return Ok(RewriteAction::RemoveHeader { name });
    }
    Err(anyhow!("choose what the rule does"))
}

fn set_enabled(project: &Path, id: uuid::Uuid, enabled: bool) -> Result<()> {
    let app = open(project)?;
    let mut rule = app
        .rewrite_rules()?
        .into_iter()
        .find(|r| r.id == id)
        .ok_or_else(|| anyhow!("no rule with id {id}"))?;
    rule.enabled = enabled;
    app.update_rewrite_rule(&Actor::Cli, rule)?;
    println!(
        "{} rule {id}.",
        if enabled { "Enabled" } else { "Disabled" }
    );
    Ok(())
}

pub fn run(project: &Path, command: RulesCommand) -> Result<()> {
    match command {
        RulesCommand::List => {
            let rules = open(project)?.rewrite_rules()?;
            if rules.is_empty() {
                println!("No rules. Add one with `krypton rules add`.");
            }
            for r in rules {
                println!(
                    "{}  {:<8} {:<8} {}{}  {}",
                    r.id,
                    if r.enabled { "on" } else { "off" },
                    r.target.as_str(),
                    r.name,
                    if r.in_scope_only { "" } else { " (all hosts)" },
                    describe(&r.action)
                );
            }
        }
        RulesCommand::Add(mut args) => {
            let action = action(&mut args)?;
            let rule = RewriteRule {
                id: uuid::Uuid::nil(),
                name: args.name,
                enabled: !args.disabled,
                target: match args.target {
                    RuleTargetArg::Request => RuleTarget::Request,
                    RuleTargetArg::Response => RuleTarget::Response,
                },
                action,
                in_scope_only: !args.all_hosts,
            };
            let rule = open(project)?.add_rewrite_rule(&Actor::Cli, rule)?;
            println!("Added rule {} ({}).", rule.id, describe(&rule.action));
            println!("It applies the next time the proxy forwards a matching message.");
        }
        RulesCommand::Remove { id } => {
            open(project)?.remove_rewrite_rule(&Actor::Cli, id)?;
            println!("Removed rule {id}.");
        }
        RulesCommand::Enable { id } => set_enabled(project, id, true)?,
        RulesCommand::Disable { id } => set_enabled(project, id, false)?,
    }
    Ok(())
}
