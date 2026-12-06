//! `krypton oast`: the callback server for blind checks (ADR 0020).

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use krypton_domain::{Actor, CallbackConfig};
use tokio::net::{TcpListener, UdpSocket};

use crate::OastCommand;
use crate::commands::open;

pub fn run(project: &Path, cmd: OastCommand) -> Result<()> {
    if let OastCommand::Serve {
        http,
        dns,
        answer,
        token,
    } = cmd
    {
        return serve(http, dns, answer, token);
    }
    let app = open(project)?;
    match cmd {
        OastCommand::Serve { .. } => unreachable!("handled above"),
        OastCommand::Set {
            server,
            token,
            domain,
            probe_url,
            wait,
        } => {
            app.set_callback_config(
                &Actor::Cli,
                Some(CallbackConfig {
                    server,
                    token,
                    domain,
                    probe_url,
                    wait_seconds: wait,
                }),
            )?;
            println!("Callback server set. Blind checks run in scans from now on.");
        }
        OastCommand::Show => match app.callback_config()? {
            Some(c) => {
                println!("server  {}", c.server);
                println!(
                    "domain  {}",
                    c.domain
                        .as_deref()
                        .unwrap_or("(none; DNS lookups are not heard)")
                );
                if let Some(probe) = &c.probe_url {
                    println!("probes  {probe}");
                }
                println!("token   {}...", c.token.chars().take(4).collect::<String>());
                println!("wait    {} s after a scan's last probe", c.wait_seconds);
            }
            None => println!("No callback server. Blind checks are skipped."),
        },
        OastCommand::Clear => {
            app.set_callback_config(&Actor::Cli, None)?;
            println!("Callback server removed.");
        }
        OastCommand::Poll => {
            let options = app.client_options()?;
            let runtime = tokio::runtime::Runtime::new()?;
            let poll = runtime.block_on(app.poll_callbacks(&Actor::Cli, &options))?;
            println!(
                "{} interactions, {} from this project's probes, {} new findings.",
                poll.interactions, poll.matched, poll.new_findings
            );
        }
    }
    Ok(())
}

fn serve(
    http: std::net::SocketAddr,
    dns: Option<std::net::SocketAddr>,
    answer: Option<std::net::Ipv4Addr>,
    token: Option<String>,
) -> Result<()> {
    let token = match token {
        Some(t) if t.trim().len() >= 16 => t.trim().to_string(),
        Some(_) => anyhow::bail!("the token must be at least 16 characters"),
        None => {
            let made = uuid::Uuid::new_v4().simple().to_string();
            println!("token: {made}");
            made
        }
    };
    let runtime = tokio::runtime::Runtime::new()?;
    runtime.block_on(async {
        let log = Arc::new(krypton_oast::Log::new());
        let listener = TcpListener::bind(http)
            .await
            .with_context(|| format!("could not listen on {http}"))?;
        println!("HTTP on {http}");
        tokio::spawn(krypton_oast::serve_http(
            listener,
            Arc::clone(&log),
            token.into(),
        ));
        if let Some(dns) = dns {
            let socket = UdpSocket::bind(dns)
                .await
                .with_context(|| format!("could not listen on {dns} (UDP)"))?;
            println!("DNS on {dns}");
            tokio::spawn(krypton_oast::serve_dns(socket, Arc::clone(&log), answer));
        }
        println!("Press Ctrl+C to stop. Interactions are kept in memory only.");
        tokio::signal::ctrl_c().await?;
        Ok(())
    })
}
