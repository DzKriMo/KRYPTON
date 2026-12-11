//! DOM-based cross-site scripting (ADR 0029). A headless browser opens
//! captured pages with probes in their query and fragment, and a probe
//! counts only when its script runs in the page.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::LazyLock;
use std::time::Duration;

use krypton_domain::{
    Actor, AuditEvent, AuditOutcome, Confidence, Evidence, ExchangeId, Severity, Sighting, Source,
};
use regex::Regex;
use serde::Serialize;
use url::Url;

use crate::browser::{Session, find_browser, no_browser, role_headers};
use crate::repeater::SendRequest;
use crate::scanner::response_text;
use crate::service::{AppError, Krypton};
use crate::sitemap::{header_values, path_template, split_message};

type Result<T> = std::result::Result<T, AppError>;

/// What a DOM scan does.
#[derive(Debug, Clone)]
pub struct DomScanSpec {
    /// Captured GET requests whose pages are opened with probes.
    pub exchanges: Vec<ExchangeId>,
    /// Open pages with this role's headers and session.
    pub role: Option<String>,
    /// The browser to run; found on this machine when not given.
    pub browser: Option<PathBuf>,
    /// How long to wait after a page loads for its scripts to run.
    pub settle: Duration,
    /// Every request the pages make, together.
    pub max_requests: u64,
}

/// What a DOM scan did.
#[derive(Debug, Clone, Default, Serialize)]
pub struct DomScanReport {
    /// Pages tested.
    pub pages: u64,
    /// Times a page was opened with probes.
    pub loads: u64,
    /// Requests the pages made.
    pub requests: u64,
    pub findings: u64,
}

/// Probes, with `ID` for the name each one calls back with. They cover
/// HTML written with `innerHTML` or `document.write`, attribute values,
/// a `<select>` being written, JavaScript strings, and addresses given to
/// `location` or `href`.
const PAYLOADS: &[&str] = &[
    "<img src=x onerror=__krypton('ID')>",
    "\"><img src=x onerror=__krypton('ID')>",
    "'><img src=x onerror=__krypton('ID')>",
    "</option></select><img src=x onerror=__krypton('ID')>",
    "'-__krypton('ID')-'",
    "\"-__krypton('ID')-\"",
    "javascript:__krypton('ID')",
];

/// A page whose own script reads the address, so a probe in the fragment
/// is worth a try.
static READS_LOCATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"location\.(hash|href|search)|document\.(URL|documentURI|baseURI)|location\)")
        .expect("pattern")
});

/// Where a probe goes.
const FRAGMENT: &str = "#";

struct Target {
    exchange: ExchangeId,
    url: Url,
    host: String,
    location: String,
    /// Query parameters, raw as captured.
    pairs: Vec<(String, String)>,
    fragment: bool,
}

/// Escapes what would end a query value or change how it is read, and
/// leaves the rest as a person would type it; the browser encodes what
/// else it must, as it would for a link.
fn query_value(value: &str) -> String {
    value
        .chars()
        .map(|c| match c {
            '&' | '#' | '+' | '%' => format!("%{:02X}", c as u32),
            _ => c.to_string(),
        })
        .collect()
}

/// The pages worth testing: GET requests for HTML in scope, one per path
/// and set of parameter names.
fn targets(app: &Krypton, exchanges: &[ExchangeId]) -> Result<Vec<Target>> {
    let policy = app.scope()?;
    let store = app.store();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for id in exchanges {
        let record = app.exchange(*id)?;
        if !record.method.eq_ignore_ascii_case("GET") || !record.in_scope {
            continue;
        }
        let Ok(mut url) = Url::parse(&record.url) else {
            continue;
        };
        url.set_fragment(None);
        if !policy
            .evaluate_url(url.as_str())
            .is_ok_and(|d| d.is_in_scope())
        {
            continue;
        }
        let Some(blob) = record.response_blob else {
            continue;
        };
        let response = store.blob(blob)?;
        let (headers, _) = split_message(&response);
        let html = header_values(headers, "content-type")
            .next()
            .is_some_and(|t| t.to_ascii_lowercase().contains("html"));
        if !html {
            continue;
        }
        let pairs: Vec<(String, String)> = url
            .query()
            .unwrap_or_default()
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| match p.split_once('=') {
                Some((k, v)) => (k.to_string(), v.to_string()),
                None => (p.to_string(), String::new()),
            })
            .collect();
        let fragment = READS_LOCATION.is_match(&response_text(&response));
        if pairs.is_empty() && !fragment {
            continue;
        }
        let location = format!("GET {}", path_template(url.path()));
        let mut names: Vec<&str> = pairs.iter().map(|(k, _)| k.as_str()).collect();
        names.sort_unstable();
        let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
        if !seen.insert((host.clone(), location.clone(), names.join("&"))) {
            continue;
        }
        out.push(Target {
            exchange: record.id,
            url,
            host,
            location,
            pairs,
            fragment,
        });
    }
    Ok(out)
}

fn decoded(name: &str) -> String {
    url::form_urlencoded::parse(format!("{name}=").as_bytes())
        .next()
        .map_or_else(|| name.to_string(), |(k, _)| k.into_owned())
}

/// A probe whose script ran.
struct Hit {
    /// Which of the targets it is in.
    target: usize,
    /// The parameter's name as written in the query, or `FRAGMENT`.
    place: String,
    url: Url,
    /// The probe as it was put in the page.
    probe: String,
}

/// The finding for a probe that ran. When the server's own response
/// carries the probe unencoded, the page did not build it from the
/// address: it is reflected cross-site scripting, seen to run.
fn sighting(target: &Target, place: &str, url: &str, reflected: bool) -> Sighting {
    let (where_, detail) = if place == FRAGMENT {
        ("the URL fragment".to_string(), "fragment:".to_string())
    } else {
        let name = decoded(place);
        (format!("query parameter `{name}`"), format!("query:{name}"))
    };
    if reflected {
        return Sighting {
            check: "reflected-xss".into(),
            title: format!("Reflected cross-site scripting in {where_}"),
            severity: Severity::High,
            confidence: Confidence::Certain,
            host: target.host.clone(),
            location: target.location.clone(),
            detail,
            description: format!(
                "The server writes {where_} into the page without encoding it, and a probe \
                 placed there ran when the page was opened in a real browser. A link with a \
                 script in it runs that script for whoever opens it."
            ),
            remediation: "Encode user input for the context it is written into (HTML body, \
                          attribute, script), error messages included, and add a \
                          Content-Security-Policy."
                .into(),
            reproduction: vec![
                format!("Open {url} in a browser."),
                "The probe calls `__krypton`; put `alert(1)` in its place to see it run.".into(),
            ],
            evidence: vec![Evidence {
                exchange: Some(target.exchange),
                part: "request".into(),
                snippet: url.chars().take(300).collect(),
            }],
        };
    }
    Sighting {
        check: "dom-xss".into(),
        title: format!("DOM-based cross-site scripting in {where_}"),
        severity: Severity::High,
        confidence: Confidence::Certain,
        host: target.host.clone(),
        location: target.location.clone(),
        detail,
        description: format!(
            "A script in the page takes {where_} from the address and writes it where it \
             runs. A probe placed there ran in a real browser and called back, so a link with \
             a script in it runs that script for whoever opens it. The server may never see \
             the value."
        ),
        remediation: "Write values from the address into the page with textContent or \
                      setAttribute, never with innerHTML, document.write or eval, and only \
                      assign addresses that start with http: or https: to location or href."
            .into(),
        reproduction: vec![
            format!("Open {url} in a browser."),
            "The probe calls `__krypton`; put `alert(1)` in its place to see it run.".into(),
        ],
        evidence: vec![Evidence {
            exchange: Some(target.exchange),
            part: "request".into(),
            snippet: url.chars().take(300).collect(),
        }],
    }
}

impl Krypton {
    /// Opens captured pages in a headless browser with probes in their
    /// query parameters and fragment, and reports each place whose probe
    /// ran. Only people may: it runs a program on this machine.
    pub async fn dom_scan(&self, actor: &Actor, spec: &DomScanSpec) -> Result<DomScanReport> {
        if actor.is_agent() {
            return Err(AppError::NotPermitted(
                "only a person can start a browser scan".into(),
            ));
        }
        let targets = targets(self, &spec.exchanges)?;
        if targets.is_empty() {
            return Err(AppError::Invalid(
                "none of the requests is an in-scope GET page with parameters or a script \
                 that reads its address"
                    .into(),
            ));
        }
        let browser = spec
            .browser
            .clone()
            .or_else(find_browser)
            .ok_or_else(no_browser)?;
        let extra_headers = spec
            .role
            .as_deref()
            .map(|r| role_headers(self, actor, r))
            .transpose()?;
        self.audit(
            AuditEvent::now(actor, "dom_scan.start", AuditOutcome::Allowed).with_detail(format!(
                "{} pages with {}",
                targets.len(),
                browser.display()
            )),
        )?;
        let policy = self.scope()?;
        let running = self
            .start_browser(
                &browser,
                Source::Scanner,
                &policy,
                spec.max_requests,
                extra_headers,
            )
            .await?;
        let mut report = DomScanReport::default();
        let mut sightings = Vec::new();
        let mut next_id = 0u64;
        for (index, target) in targets.iter().enumerate() {
            if !running.session.requests_left() {
                break;
            }
            report.pages += 1;
            let found = probe_page(
                &running.session,
                index,
                target,
                spec.settle,
                &mut next_id,
                &mut report,
            )
            .await;
            sightings.extend(found);
        }
        let (requests, _) = running.finish().await;
        report.requests = requests;
        let options = self.client_options()?;
        let mut sightings_found = Vec::new();
        for hit in sightings {
            let reflected = hit.place != FRAGMENT
                && self
                    .serves_probe(actor, spec.role.clone(), &hit, &options)
                    .await;
            let target = &targets[hit.target];
            sightings_found.push(sighting(target, &hit.place, hit.url.as_str(), reflected));
        }
        for sighting in &sightings_found {
            match self.store().record_finding(sighting) {
                Ok(_) => report.findings += 1,
                Err(e) => tracing::warn!("could not record a finding: {e}"),
            }
        }
        self.audit(
            AuditEvent::now(actor, "dom_scan.finish", AuditOutcome::Allowed).with_detail(format!(
                "{} pages, {} loads, {} findings",
                report.pages, report.loads, report.findings
            )),
        )?;
        Ok(report)
    }

    /// Whether the server's answer to a probed address holds the probe
    /// unencoded. The request is sent again outside the browser, as the
    /// role, and recorded like any other.
    async fn serves_probe(
        &self,
        actor: &Actor,
        role: Option<String>,
        hit: &Hit,
        options: &krypton_proxy::client::ClientOptions,
    ) -> bool {
        let host = match hit.url.port() {
            Some(port) => format!("{}:{port}", hit.url.host_str().unwrap_or_default()),
            None => hit.url.host_str().unwrap_or_default().to_string(),
        };
        let path = &hit.url[url::Position::BeforePath..url::Position::AfterQuery];
        let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\n\r\n");
        let sent = self
            .send(
                actor,
                SendRequest {
                    role,
                    ..SendRequest::new(hit.url.origin().ascii_serialization(), request.into_bytes())
                },
                options,
                None,
            )
            .await;
        match sent {
            Ok((_, Some(response))) => {
                // What runs is the tag; the characters before it only
                // break out of where the value lands, and a server that
                // echoes part of a value, as database errors do, may drop
                // them.
                let runs = hit
                    .probe
                    .find('<')
                    .map_or(hit.probe.as_str(), |i| &hit.probe[i..]);
                response_text(&response).contains(runs)
            }
            _ => false,
        }
    }
}

/// Opens one page once per probe, with the probe in every parameter not
/// yet shown to be a way in, each with its own name, and then in the
/// fragment with the query as captured.
async fn probe_page(
    session: &Session,
    index: usize,
    target: &Target,
    settle: Duration,
    next_id: &mut u64,
    report: &mut DomScanReport,
) -> Vec<Hit> {
    let mut found: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    for in_fragment in [false, true] {
        if in_fragment && !target.fragment {
            continue;
        }
        for template in PAYLOADS {
            if !session.requests_left() {
                return out;
            }
            // Each probe's name, to the parameter it is in and the probe.
            let mut ids: HashMap<String, (String, String)> = HashMap::new();
            let mut url = target.url.clone();
            if in_fragment {
                if found.contains(FRAGMENT) {
                    break;
                }
                *next_id += 1;
                let id = format!("kr{next_id}");
                let probe = template.replace("ID", &id);
                url.set_fragment(Some(&probe));
                ids.insert(id, (FRAGMENT.to_string(), probe));
            } else {
                let mut used: HashSet<&str> = HashSet::new();
                let query: Vec<String> = target
                    .pairs
                    .iter()
                    .map(|(name, value)| {
                        if found.contains(name) || !used.insert(name.as_str()) {
                            return format!("{name}={value}");
                        }
                        *next_id += 1;
                        let id = format!("kr{next_id}");
                        let probe = template.replace("ID", &id);
                        let written = query_value(&probe);
                        ids.insert(id, (name.clone(), probe));
                        format!("{name}={written}")
                    })
                    .collect();
                if ids.is_empty() {
                    break;
                }
                url.set_query(Some(&query.join("&")));
            }
            // Only the fragment changing would not load the page again.
            if in_fragment {
                session.load("about:blank", Duration::ZERO).await;
            }
            session.take_calls();
            if !session.load(url.as_str(), settle).await {
                continue;
            }
            report.loads += 1;
            for called in session.take_calls() {
                if let Some((place, probe)) = ids.get(&called)
                    && found.insert(place.clone())
                {
                    out.push(Hit {
                        target: index,
                        place: place.clone(),
                        url: url.clone(),
                        probe: probe.clone(),
                    });
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_values_keep_what_sinks_need() {
        assert_eq!(
            query_value("</select><img src=x onerror=f('a')>"),
            "</select><img src=x onerror=f('a')>"
        );
        assert_eq!(query_value("a&b#c+d%"), "a%26b%23c%2Bd%25");
        assert!(READS_LOCATION.is_match("var l = document.location.href;"));
        assert!(!READS_LOCATION.is_match("<a href=\"/x\">x</a>"));
    }
}
