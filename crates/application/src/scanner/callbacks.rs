//! Out-of-band callbacks (ADR 0020): settings, and polling the callback
//! server to turn heard ids into findings.

use krypton_domain::{
    Actor, AuditEvent, AuditOutcome, CallbackConfig, Confidence, Evidence, Sighting,
};
use krypton_oast::{Interaction, Kind};
use krypton_proxy::client::{ClientOptions, prepare};
use serde::Serialize;
use tracing::warn;
use url::Url;

use super::passive::response_text;
use crate::service::{AppError, Krypton};

type Result<T> = std::result::Result<T, AppError>;

/// The server's page size; a shorter page is the last one.
const PAGE: usize = 500;

/// What one poll found.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct CallbackPoll {
    /// Interactions the server reported since the last poll.
    pub interactions: u64,
    /// Of those, how many matched a probe from this project.
    pub matched: u64,
    pub new_findings: u64,
}

/// Where probes send the application, worked out from the settings.
#[derive(Debug, Clone)]
pub(crate) struct CallbackTarget {
    server: String,
    domain: Option<String>,
}

impl CallbackTarget {
    pub(crate) fn new(config: &CallbackConfig) -> Self {
        Self {
            server: config
                .probe_url
                .as_deref()
                .unwrap_or(&config.server)
                .trim_end_matches('/')
                .to_string(),
            domain: config.domain.clone(),
        }
    }

    /// An address that reaches the server over HTTP with `id` in it.
    pub(crate) fn url(&self, id: &str) -> String {
        match &self.domain {
            Some(domain) => format!("http://{id}.{domain}/"),
            None => format!("{}/{id}", self.server),
        }
    }

    /// A host name whose lookup reaches the server, if there is a domain.
    pub(crate) fn name(&self, id: &str) -> Option<String> {
        self.domain.as_ref().map(|d| format!("{id}.{d}"))
    }
}

/// Checks that `address` is `scheme://host[:port]`.
fn check_address(what: &str, address: &str) -> Result<()> {
    let url = Url::parse(address.trim())
        .map_err(|e| AppError::Invalid(format!("{what} `{address}`: {e}")))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(AppError::Invalid(format!(
            "the {what} must be an http or https address"
        )));
    }
    if url.path() != "/" || url.query().is_some() {
        return Err(AppError::Invalid(format!(
            "give the {what} as scheme://host[:port], with no path"
        )));
    }
    Ok(())
}

fn check_config(config: &CallbackConfig) -> Result<()> {
    check_address("callback server", &config.server)?;
    if let Some(probe) = &config.probe_url {
        check_address("probe address", probe)?;
    }
    if config.token.trim().len() < 16 {
        return Err(AppError::Invalid(
            "the callback token must be at least 16 characters".into(),
        ));
    }
    if let Some(domain) = &config.domain {
        let ok = !domain.is_empty()
            && domain.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            });
        if !ok {
            return Err(AppError::Invalid(format!(
                "`{domain}` is not a domain name"
            )));
        }
    }
    if config.wait_seconds > 300 {
        return Err(AppError::Invalid(
            "wait at most 300 seconds for callbacks".into(),
        ));
    }
    Ok(())
}

impl Krypton {
    /// The callback settings, token included. Clients show it masked.
    pub fn callback_config(&self) -> Result<Option<CallbackConfig>> {
        Ok(self.store().callback_config()?)
    }

    /// Saves or removes the callback settings. MCP clients cannot.
    pub fn set_callback_config(&self, actor: &Actor, config: Option<CallbackConfig>) -> Result<()> {
        if matches!(actor, Actor::Mcp(_)) {
            return Err(AppError::NotPermitted(
                "MCP clients cannot change the callback server".into(),
            ));
        }
        let config = config.map(|mut c| {
            c.server = c.server.trim().trim_end_matches('/').to_string();
            c.token = c.token.trim().to_string();
            c.probe_url = c
                .probe_url
                .map(|p| p.trim().trim_end_matches('/').to_string())
                .filter(|p| !p.is_empty());
            c.domain = c
                .domain
                .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
                .filter(|d| !d.is_empty());
            c
        });
        if let Some(config) = &config {
            check_config(config)?;
        }
        self.store().set_callback_config(config.as_ref())?;
        self.audit(
            AuditEvent::now(actor, "callbacks.set", AuditOutcome::Allowed)
                .with_detail(config.map_or_else(|| "removed".to_string(), |c| c.server)),
        )?;
        Ok(())
    }

    /// Asks the callback server what it heard since the last poll and
    /// records a finding for each interaction that matches a probe.
    pub async fn poll_callbacks(
        &self,
        actor: &Actor,
        options: &ClientOptions,
    ) -> Result<CallbackPoll> {
        if matches!(actor, Actor::Mcp(_)) {
            return Err(AppError::NotPermitted(
                "MCP clients cannot poll the callback server".into(),
            ));
        }
        let config = self
            .callback_config()?
            .ok_or_else(|| AppError::Invalid("no callback server is set".into()))?;
        let store = self.store();
        let mut poll = CallbackPoll::default();
        loop {
            let since = store.callback_cursor()?;
            let page = fetch(&config, since, options).await?;
            let last = page.last().map(|i| i.seq);
            for interaction in &page {
                poll.interactions += 1;
                if let Some(new) = self.match_interaction(interaction)? {
                    poll.matched += 1;
                    poll.new_findings += u64::from(new);
                }
            }
            if let Some(last) = last {
                store.set_callback_cursor(last)?;
            }
            if page.len() < PAGE {
                break;
            }
        }
        self.audit(
            AuditEvent::now(actor, "callbacks.poll", AuditOutcome::Allowed)
                .with_target(config.server.clone())
                .with_detail(format!(
                    "{} interactions, {} matched, {} new findings",
                    poll.interactions, poll.matched, poll.new_findings
                )),
        )?;
        Ok(poll)
    }

    /// Records a finding if the interaction's id belongs to a probe.
    /// Returns whether the finding is new, or `None` for no match.
    fn match_interaction(&self, interaction: &Interaction) -> Result<Option<bool>> {
        let store = self.store();
        let Some(probe) = store.callback_probe(&interaction.id)? else {
            return Ok(None);
        };
        let mut sighting: Sighting = probe.sighting;
        // A fetch proves the request was made; a lookup alone may come
        // from something that only checked the name.
        sighting.confidence = match interaction.kind {
            Kind::Http => Confidence::Certain,
            Kind::Dns => Confidence::Firm,
        };
        let kind = match interaction.kind {
            Kind::Http => "HTTP request",
            Kind::Dns => "DNS lookup",
        };
        let at = interaction
            .at
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default();
        sighting.evidence.push(Evidence {
            exchange: None,
            part: "callback".into(),
            snippet: format!(
                "{kind} from {} at {at}:\n{}",
                interaction.remote, interaction.detail
            )
            .chars()
            .take(600)
            .collect(),
        });
        let (_, new) = store.record_finding(&sighting)?;
        Ok(Some(new))
    }
}

/// One page of interactions after `since`.
async fn fetch(
    config: &CallbackConfig,
    since: u64,
    options: &ClientOptions,
) -> Result<Vec<Interaction>> {
    let url = Url::parse(&config.server).map_err(|e| AppError::Invalid(e.to_string()))?;
    let host = match url.port() {
        Some(port) => format!("{}:{port}", url.host_str().unwrap_or_default()),
        None => url.host_str().unwrap_or_default().to_string(),
    };
    let request = format!(
        "GET /interactions?since={since} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        config.token
    );
    let prepared = prepare(&config.server, request.as_bytes(), options.tls.clone())
        .map_err(|e| AppError::Invalid(format!("callback server: {e}")))?;
    let sent = prepared.send(options).await;
    if let Some(error) = sent.error {
        return Err(AppError::Invalid(format!(
            "could not reach the callback server: {error}"
        )));
    }
    let response = sent.response.map(|r| r.bytes).unwrap_or_default();
    match sent.status {
        Some(200) => {}
        Some(401) => {
            return Err(AppError::Invalid(
                "the callback server refused the token".into(),
            ));
        }
        other => {
            return Err(AppError::Invalid(format!(
                "the callback server answered {}",
                other.map_or_else(|| "nothing".into(), |s| s.to_string())
            )));
        }
    }
    serde_json::from_str(&response_text(&response)).map_err(|e| {
        warn!("callback server reply: {e}");
        AppError::Invalid(format!(
            "the callback server's reply is not a list of interactions: {e}"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(server: &str, domain: Option<&str>) -> CallbackConfig {
        CallbackConfig {
            server: server.into(),
            token: "0123456789abcdef".into(),
            domain: domain.map(str::to_string),
            probe_url: None,
            wait_seconds: 10,
        }
    }

    #[test]
    fn settings_are_checked() {
        assert!(
            check_config(&config(
                "https://oast.example.com",
                Some("oast.example.com")
            ))
            .is_ok()
        );
        assert!(check_config(&config("http://10.0.0.5:8080", None)).is_ok());
        assert!(check_config(&config("ftp://x", None)).is_err());
        assert!(check_config(&config("https://x/poll", None)).is_err());
        assert!(check_config(&config("https://x", Some("bad domain"))).is_err());
        let mut short = config("https://x", None);
        short.token = "abc".into();
        assert!(check_config(&short).is_err());
    }

    #[test]
    fn probes_use_the_domain_when_there_is_one() {
        let with = CallbackTarget::new(&config("https://oast.example.com", Some("o.example.com")));
        assert_eq!(with.url("kr1"), "http://kr1.o.example.com/");
        assert_eq!(with.name("kr1").as_deref(), Some("kr1.o.example.com"));
        let without = CallbackTarget::new(&config("http://10.0.0.5:8080", None));
        assert_eq!(without.url("kr1"), "http://10.0.0.5:8080/kr1");
        assert!(without.name("kr1").is_none());
        let mut behind = config("http://127.0.0.1:8080", None);
        behind.probe_url = Some("http://host.docker.internal:8080".into());
        assert_eq!(
            CallbackTarget::new(&behind).url("kr1"),
            "http://host.docker.internal:8080/kr1"
        );
    }
}
