use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use krypton_application::{
    InterceptMode, Krypton, McpSendPolicy, MessagePart, Redaction, SendRequest, SiteMapEndpoint,
    SiteMapQuery,
};
use krypton_domain::{Actor, AuditEvent, AuditOutcome, ExchangeId, TrafficQuery, WsDirection};
use krypton_http_model::crlf_head;
use krypton_proxy::{Interceptor, Proxy, ProxyConfig, ProxyCredentials, UpstreamProxy};
use krypton_scope::{HostMatcher, PathPrefix, RuleAction, Scheme, ScopeRule, Verdict};
use krypton_tls::{CA_CERT_FILE, CA_KEY_FILE, CertificateAuthority, default_ca_dir};

use crate::output::{audit_line, exchange_line, timestamp};
use crate::{
    ActionArg, AddRuleArgs, CaCommand, CaDir, PartArg, ProxyArgs, RaceArgs, ScopeCommand, SendArgs,
    SettingsCommand, SitemapCommand, TrafficCommand, VarsCommand,
};

pub(crate) fn open(project: &Path) -> Result<Krypton> {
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
    let remote = !args.listen.ip().is_loopback();
    if remote && !args.allow_remote {
        bail!(
            "{} is not a loopback address; pass --allow-remote if other machines should be able to use this proxy",
            args.listen
        );
    }
    if remote && args.auth.is_none() && !args.no_auth {
        bail!(
            "a proxy reachable from other machines needs a password: pass --auth user:password, or --no-auth to run without one"
        );
    }
    let app = open(project)?;
    let auth = args
        .auth
        .as_deref()
        .map(str::parse::<ProxyCredentials>)
        .transpose()
        .map_err(anyhow::Error::msg)?;
    let upstream = match &args.upstream {
        Some(url) => Some(url.parse::<UpstreamProxy>().map_err(anyhow::Error::msg)?),
        None => app.upstream_proxy()?,
    };
    let config = ProxyConfig {
        listen: args.listen,
        max_capture_bytes: args.max_capture_bytes,
        upstream: upstream.clone(),
        auth: auth.clone(),
        ..ProxyConfig::default()
    };
    let interception = if args.intercept_https {
        let dir = ca_dir(&args.ca)?;
        let ca = CertificateAuthority::load(&dir)?;
        let mode = if args.intercept_out_of_scope {
            InterceptMode::All
        } else {
            InterceptMode::InScope
        };
        Some((Arc::new(Interceptor::new(ca)?), mode))
    } else {
        None
    };

    let runtime = tokio::runtime::Runtime::new()?;
    runtime.block_on(async {
        let mut proxy = Proxy::bind(config, app.capture_sink())
            .await
            .with_context(|| format!("could not listen on {}", args.listen))?;
        let rules = app.rewrite_rules()?.iter().filter(|r| r.enabled).count();
        if !args.no_rules {
            proxy = proxy.with_rewriter(app.rewriter());
        }
        let https = match &interception {
            None => "HTTPS is tunnelled without inspection".to_string(),
            Some((interceptor, mode)) => {
                proxy =
                    proxy.with_interception(Arc::clone(interceptor), app.intercept_policy(*mode));
                let which = match mode {
                    InterceptMode::InScope => "in-scope hosts",
                    InterceptMode::All => "all hosts",
                };
                format!(
                    "HTTPS is decrypted for {which} with CA {}",
                    interceptor.ca().fingerprint()
                )
            }
        };
        let addr = proxy.local_addr()?;
        let mut notes = vec![https];
        if let Some(upstream) = &upstream {
            notes.push(format!("traffic goes through {upstream}"));
        }
        if let Some(auth) = &auth {
            notes.push(format!("clients log in as {}", auth.username));
        } else if remote {
            notes.push("no password is required".to_string());
        }
        notes.push(if args.no_rules {
            "match-and-replace rules are off".to_string()
        } else {
            format!("{} match-and-replace rules enabled", rules)
        });
        let detail = notes.join("; ");
        app.audit(
            AuditEvent::now(&Actor::Cli, "proxy.start", AuditOutcome::Allowed)
                .with_target(addr.to_string())
                .with_detail(detail.clone()),
        )?;
        println!("Proxy listening on http://{addr}");
        for note in &notes {
            println!("  {note}");
        }
        if let Some(policy) = app.retention_policy()? {
            println!("  history retention: {}, checked hourly", policy.describe());
        }
        println!("Press Ctrl+C to stop.");

        let retention = app.spawn_retention(Actor::Cli);
        let result = proxy
            .run(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await;
        retention.abort();
        result?;

        app.audit(
            AuditEvent::now(&Actor::Cli, "proxy.stop", AuditOutcome::Allowed)
                .with_target(addr.to_string()),
        )?;
        Ok(())
    })
}

fn ca_dir(args: &CaDir) -> Result<PathBuf> {
    match &args.ca_dir {
        Some(dir) => Ok(dir.clone()),
        None => default_ca_dir().context("could not find a local data directory; pass --ca-dir"),
    }
}

fn print_trust_steps(dir: &Path, ca: &CertificateAuthority) {
    println!("Certificate  {}", dir.join(CA_CERT_FILE).display());
    println!("Private key  {}", dir.join(CA_KEY_FILE).display());
    println!("SHA-256      {}", ca.fingerprint());
    println!();
    println!("To intercept HTTPS, trust the certificate (never the key) in the client");
    println!("you test with, ideally a browser profile used only for testing, then run");
    println!("`krypton proxy --intercept-https`. Anyone with the private key can");
    println!("impersonate any site to clients that trust this certificate.");
}

pub fn ca(command: CaCommand) -> Result<()> {
    match command {
        CaCommand::Init(args) => {
            let dir = ca_dir(&args)?;
            let ca = CertificateAuthority::generate()?;
            ca.save(&dir, false)?;
            println!("Created a new KRYPTON CA.");
            print_trust_steps(&dir, &ca);
        }
        CaCommand::Show(args) => {
            let dir = ca_dir(&args)?;
            let ca = CertificateAuthority::load(&dir)?;
            print_trust_steps(&dir, &ca);
        }
        CaCommand::Export { file, ca } => {
            let authority = CertificateAuthority::load(&ca_dir(&ca)?)?;
            std::fs::write(&file, authority.cert_pem())
                .with_context(|| format!("could not write {}", file.display()))?;
            println!("Wrote the CA certificate to {}", file.display());
            println!("SHA-256 {}", authority.fingerprint());
        }
        CaCommand::Regenerate(args) => {
            let dir = ca_dir(&args)?;
            let old = CertificateAuthority::load(&dir)
                .ok()
                .map(|ca| ca.fingerprint());
            let ca = CertificateAuthority::generate()?;
            ca.save(&dir, true)?;
            println!("Replaced the KRYPTON CA.");
            if let Some(old) = old {
                println!(
                    "Remove the old certificate ({old}) from every trust store it was added to."
                );
            }
            print_trust_steps(&dir, &ca);
        }
    }
    Ok(())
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
            let id = parse_exchange_id(&id)?;
            print_exchange(&app, id, reveal)?;
        }
        TrafficCommand::Ws { id, limit, offset } => {
            let id = parse_exchange_id(&id)?;
            print_websocket_messages(&app, id, limit, offset)?;
        }
    }
    Ok(())
}

/// Prints one page of a connection's messages, oldest first, each with a
/// line of metadata and its payload as text.
fn print_websocket_messages(app: &Krypton, id: ExchangeId, limit: u32, offset: u32) -> Result<()> {
    let total = app.websocket_message_count(id)?;
    let messages = app.websocket_messages(id, limit, offset)?;
    if messages.is_empty() {
        println!("No messages recorded for {id} at offset {offset} ({total} in all).");
        return Ok(());
    }
    for m in &messages {
        let arrow = match m.direction {
            WsDirection::ClientToServer => "client > server",
            WsDirection::ServerToClient => "server > client",
        };
        let mut line = format!(
            "#{} {} {arrow} {} {} bytes",
            m.seq,
            timestamp(m.at),
            m.kind(),
            m.size
        );
        if m.injected {
            line.push_str(", sent from KRYPTON");
        }
        if m.compressed {
            line.push_str(", compressed");
        }
        if m.truncated {
            line.push_str(", only the first part stored");
        }
        match m.close_status() {
            Some((code, reason)) => {
                line.push_str(&format!(", code {code}"));
                if !reason.is_empty() {
                    line.push_str(&format!(", reason: {reason}"));
                }
                println!("{line}");
            }
            None => {
                println!("{line}");
                if !m.payload.is_empty() {
                    println!("{}", String::from_utf8_lossy(&m.payload));
                }
            }
        }
    }
    let shown = u64::from(offset) + messages.len() as u64;
    if shown < total {
        println!("({shown} of {total}; next page with --offset {shown})");
    }
    Ok(())
}

pub(crate) fn parse_exchange_id(text: &str) -> Result<ExchangeId> {
    ExchangeId::from_str(text).with_context(|| format!("`{text}` is not a valid exchange id"))
}

/// Prints an exchange's metadata and both messages, redacting credential
/// headers unless `reveal` is set.
fn print_exchange(app: &Krypton, id: ExchangeId, reveal: bool) -> Result<()> {
    let record = app.exchange(id)?;
    let redaction = if reveal {
        Redaction::Reveal
    } else {
        Redaction::Redact
    };
    println!("{}", exchange_line(&record));
    println!(
        "Source: {}, {}, {}",
        record.source,
        record.protocol,
        if record.in_scope {
            "in scope"
        } else {
            "out of scope"
        }
    );
    if record.protocol == "HTTP/2" {
        println!("HTTP/2 messages are shown in a normalized text form, not as wire bytes");
    }
    if let Some(parent) = record.parent {
        println!("Derived from: {parent}");
    }
    if let Some(ms) = record.duration_ms {
        println!("Duration: {ms} ms");
    }
    if record.original_request_blob.is_some() {
        println!("Changed before sending: the request below is what was sent");
    }
    if record.original_response_blob.is_some() {
        println!("Changed before the client got it: the response below is what it received");
    }
    for note in &record.rewrites {
        println!("Match and replace: {note}");
    }
    if record.status_code == Some(101) {
        let count = app.websocket_message_count(id)?;
        println!("WebSocket: {count} messages, see `krypton traffic ws {id}`");
    }
    for part in [
        MessagePart::Request,
        MessagePart::OriginalRequest,
        MessagePart::Response,
        MessagePart::OriginalResponse,
    ] {
        let label = match part {
            MessagePart::Request => "request",
            MessagePart::OriginalRequest => "original request, as the client sent it",
            MessagePart::Response => "response",
            MessagePart::OriginalResponse => "original response, as the server sent it",
        };
        let message = app.message(&Actor::Cli, id, part, redaction)?;
        let optional = matches!(
            part,
            MessagePart::OriginalRequest | MessagePart::OriginalResponse
        );
        if message.is_none() && optional {
            continue;
        }
        println!();
        match message {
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
    Ok(())
}

pub fn vars(project: &Path, command: VarsCommand) -> Result<()> {
    let app = open(project)?;
    match command {
        VarsCommand::List => {
            let vars = app.variables(&Actor::Cli)?;
            if vars.is_empty() {
                println!("No variables. Add one with `krypton vars set NAME VALUE`.");
            }
            for v in vars {
                println!("{} = {}", v.name, v.value);
            }
        }
        VarsCommand::Set { name, value } => {
            app.set_variable(&Actor::Cli, &name, &value)?;
            println!("Set {name}. Use it as {{{{{name}}}}} with `krypton send --vars`.");
        }
        VarsCommand::Unset { name } => {
            app.remove_variable(&Actor::Cli, &name)?;
            println!("Removed {name}.");
        }
    }
    Ok(())
}

pub fn inspect(project: &Path, id: &str, part: PartArg, reveal: bool) -> Result<()> {
    use krypton_application::codec::inspect::{Param, StartLine};

    let app = open(project)?;
    let part = match part {
        PartArg::Request => MessagePart::Request,
        PartArg::Response => MessagePart::Response,
    };
    let redaction = if reveal {
        Redaction::Reveal
    } else {
        Redaction::Redact
    };
    let p = app.inspect_exchange(&Actor::Cli, parse_exchange_id(id)?, part, redaction)?;
    match &p.start_line {
        StartLine::Request {
            method,
            target,
            version,
        } => println!("Request: {method} {target} {version}"),
        StartLine::Response {
            version,
            status,
            reason,
        } => println!(
            "Response: {version} {} {reason}",
            status.map(|s| s.to_string()).unwrap_or_default()
        ),
        StartLine::Unknown { text } => println!("Start line: {text}"),
    }
    let section = |title: &str, count: usize| {
        if count > 0 {
            println!();
            println!("{title} ({count})");
        }
    };
    section("Headers", p.headers.len());
    for h in &p.headers {
        println!("  {}: {}", h.name, h.value);
    }
    let params = |title: &str, list: &[Param]| {
        section(title, list.len());
        for item in list {
            let note = if item.lossy {
                "  (not valid UTF-8)"
            } else {
                ""
            };
            println!("  {} = {}{note}", item.name, item.value);
        }
    };
    params("Query parameters", &p.query);
    params("Cookies", &p.cookies);
    section("Set-Cookie", p.set_cookies.len());
    for c in &p.set_cookies {
        println!("  {} = {}  [{}]", c.name, c.value, c.attributes.join("; "));
    }
    params("Form parameters", &p.form);
    if let Some(encoding) = &p.body.encoding {
        println!();
        println!("Body: {} bytes, {encoding} encoded", p.body.size);
    }
    if let Some(json) = &p.body.json {
        println!();
        println!("JSON body");
        for line in json.lines() {
            println!("  {line}");
        }
    }
    for jwt in &p.jwts {
        println!();
        println!(
            "JWT in {}: alg {}, {}",
            jwt.location,
            jwt.alg.as_deref().unwrap_or("?"),
            if jwt.signed { "signed" } else { "not signed" }
        );
        println!("  header {}", jwt.header);
        println!("  claims {}", jwt.claims);
        for (claim, at) in &jwt.times {
            println!("  {claim} {at}");
        }
        for note in &jwt.notes {
            println!("  note: {note}");
        }
    }
    Ok(())
}

pub fn sitemap(project: &Path, command: SitemapCommand) -> Result<()> {
    let app = open(project)?;
    match command {
        SitemapCommand::List { host, in_scope } => {
            let endpoints = app.site_map(&SiteMapQuery {
                host,
                in_scope_only: in_scope,
            })?;
            if endpoints.is_empty() {
                println!("No endpoints yet. Capture some traffic first.");
            }
            let mut origin = String::new();
            for e in &endpoints {
                let this = e.endpoint.key.origin();
                if this != origin {
                    println!("{this}");
                    origin = this;
                }
                println!("{}", endpoint_line(e));
            }
        }
        SitemapCommand::Show { id } => {
            let detail = app.site_map_endpoint(id)?;
            let e = &detail.endpoint.summary;
            println!("{} {}{}", e.key.method, e.key.origin(), e.key.path);
            println!(
                "{}: {}",
                if detail.in_scope {
                    "In scope"
                } else {
                    "Out of scope"
                },
                detail.scope_explanation
            );
            println!(
                "Seen {}, {} to {}",
                plural(e.hits, "time"),
                timestamp(e.first_seen),
                timestamp(e.last_seen)
            );
            println!("Latest exchange: {}", e.last_exchange);
            if !e.statuses.is_empty() {
                println!("Status codes: {}", counts(&e.statuses));
            }
            if !e.content_types.is_empty() {
                println!("Content types: {}", counts(&e.content_types));
            }
            println!();
            if detail.endpoint.params.is_empty() {
                println!("No parameters seen.");
            } else {
                println!("Parameters:");
                for p in &detail.endpoint.params {
                    println!("  {:<10} {}  ({}x)", p.location.as_str(), p.name, p.count);
                }
            }
            println!();
            println!("Raw URLs:");
            for url in &detail.endpoint.sample_urls {
                println!("  {url}");
            }
        }
        SitemapCommand::Rebuild => {
            let count = app.rebuild_site_map(&Actor::Cli)?;
            println!("Rebuilt the site map from {count} exchanges.");
        }
    }
    Ok(())
}

fn endpoint_line(e: &SiteMapEndpoint) -> String {
    let s = &e.endpoint;
    let mut line = format!(
        "  {:>5}  {:<7} {}  {}",
        s.id,
        s.key.method,
        s.key.path,
        plural(s.hits, "hit")
    );
    if !s.statuses.is_empty() {
        let codes: Vec<String> = s.statuses.iter().map(|(c, _)| c.to_string()).collect();
        line.push_str(&format!("  status {}", codes.join(",")));
    }
    if s.param_count > 0 {
        line.push_str(&format!("  {}", plural(s.param_count, "param")));
    }
    if !e.in_scope {
        line.push_str("  [out of scope]");
    }
    line
}

pub(crate) fn plural(n: u64, word: &str) -> String {
    if n == 1 {
        format!("1 {word}")
    } else {
        format!("{n} {word}s")
    }
}

fn counts<T: std::fmt::Display>(items: &[(T, u64)]) -> String {
    items
        .iter()
        .map(|(item, n)| format!("{item} ({n}x)"))
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn send(project: &Path, args: SendArgs) -> Result<()> {
    let app = open(project)?;
    let mut request = match &args.file {
        Some(file) => {
            std::fs::read(file).with_context(|| format!("could not read {}", file.display()))?
        }
        None => {
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut std::io::stdin(), &mut buf)?;
            buf
        }
    };
    if !args.raw {
        request = crlf_head(&request);
    }
    let parent = args.parent.as_deref().map(parse_exchange_id).transpose()?;
    let options = app.client_options()?;
    let runtime = tokio::runtime::Runtime::new()?;
    let record = runtime.block_on(app.send_request(
        &Actor::Cli,
        SendRequest {
            parent,
            use_variables: args.vars,
            role: args.role,
            ..SendRequest::new(args.target, request)
        },
        &options,
    ))?;
    print_exchange(&app, record.id, args.reveal)
}

pub fn race(project: &Path, args: RaceArgs) -> Result<()> {
    let app = open(project)?;
    let (target, request, parent) = match (&args.exchange, &args.target, &args.file) {
        (Some(id), _, _) => {
            let id = parse_exchange_id(id)?;
            let record = app.exchange(id)?;
            let message = app
                .message(&Actor::Cli, id, MessagePart::Request, Redaction::Reveal)?
                .context("that exchange has no stored request")?;
            let scheme = if record.url.starts_with("https://") {
                "https"
            } else {
                "http"
            };
            (
                format!("{scheme}://{}:{}", record.host, record.port),
                message.bytes,
                Some(id),
            )
        }
        (None, Some(target), Some(file)) => {
            let bytes = std::fs::read(file)
                .with_context(|| format!("could not read {}", file.display()))?;
            (target.clone(), crlf_head(&bytes), None)
        }
        _ => bail!("give --exchange, or --target with -f"),
    };
    let options = app.client_options()?;
    let runtime = tokio::runtime::Runtime::new()?;
    let report = runtime.block_on(app.race(
        &Actor::Cli,
        &krypton_application::RaceSpec {
            target,
            request,
            count: args.count,
            role: args.role,
            parent,
            http2: args.http2,
        },
        &options,
    ))?;
    println!(
        "Sent {} copies, released within {} ms. Kinds of response:",
        report.exchanges.len(),
        report.spread_ms
    );
    for group in &report.groups {
        let status = group.status.map_or_else(|| "---".into(), |s| s.to_string());
        let length = group.length.map_or_else(|| "-".into(), |l| l.to_string());
        println!(
            "  {:>3} x  status {status}, {length} bytes, e.g. {}",
            group.count, group.example
        );
    }
    if report.groups.len() > 1 {
        println!(
            "More than one kind of response: compare them to see whether more copies got through than should have."
        );
    }
    Ok(())
}

pub fn replay(project: &Path, id: &str, reveal: bool) -> Result<()> {
    let app = open(project)?;
    let id = parse_exchange_id(id)?;
    let options = app.client_options()?;
    let runtime = tokio::runtime::Runtime::new()?;
    let record = runtime.block_on(app.replay(&Actor::Cli, id, &options))?;
    print_exchange(&app, record.id, reveal)
}

pub fn settings(project: &Path, command: SettingsCommand) -> Result<()> {
    let app = open(project)?;
    match command {
        SettingsCommand::Show => {
            println!("mcp-send  {}", app.mcp_send_policy()?);
            match app.upstream_proxy()? {
                Some(upstream) => println!("upstream  {upstream}"),
                None => println!("upstream  none"),
            }
        }
        SettingsCommand::Upstream { url } => {
            let value = (!url.eq_ignore_ascii_case("none")).then_some(url.as_str());
            app.set_upstream_proxy(&Actor::Cli, value)?;
            match app.upstream_proxy()? {
                Some(upstream) => println!("Traffic now goes through {upstream}."),
                None => println!("Traffic now goes directly to servers."),
            }
        }
        SettingsCommand::McpSend { policy } => {
            let policy: McpSendPolicy = policy.parse().map_err(anyhow::Error::msg)?;
            app.set_mcp_send_policy(&Actor::Cli, policy)?;
            match policy {
                McpSendPolicy::Off => println!("MCP clients can no longer send requests."),
                McpSendPolicy::InScope => {
                    println!("MCP clients may now send requests to in-scope targets.");
                    println!("Every send is scope-checked, limited per session and audited.");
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
