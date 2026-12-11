//! Access-control testing (ADR 0017): captured requests are sent again as
//! each role, and with no credentials, and every response is compared
//! with the one the original user got.

use std::collections::VecDeque;
use std::sync::{Arc, LazyLock};

use krypton_domain::{
    AccessSpec, AccessVerdict, Actor, ExchangeId, ExchangeRecord, JobLimits, Source, TrafficQuery,
};
use krypton_http_model::remove_header;
use krypton_proxy::client::ClientOptions;
use krypton_storage::ResultQuery;
use regex::Regex;
use serde::Serialize;

use crate::jobs::{Inspector, JobPlan, JobWork, Planned, StartedJob};
use crate::service::{AppError, Krypton};
use crate::sitemap::{dechunk, header_values, split_message};

type Result<T> = std::result::Result<T, AppError>;

/// The label for requests sent with no credentials.
pub const ANONYMOUS: &str = "anonymous";

/// Headers that carry the original user's credentials. They are removed
/// before a request is sent as someone else.
const CREDENTIAL_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
];

/// Methods that should not change anything on the server.
const SAFE_METHODS: &[&str] = &["GET", "HEAD", "OPTIONS"];

static LOGIN_LOCATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)log-?in|sign-?in|auth").expect("a valid built-in pattern"));

/// A message's body, de-chunked.
fn body_of(message: &[u8]) -> Vec<u8> {
    let (headers, body) = split_message(message);
    if header_values(headers, "transfer-encoding")
        .any(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        dechunk(body)
    } else {
        body.to_vec()
    }
}

fn status_of(message: &[u8]) -> Option<u16> {
    let line = message.split(|&b| b == b'\n').next()?;
    String::from_utf8_lossy(line)
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// Compares a response with the original user's.
pub fn verdict(
    original_status: Option<u16>,
    original_body: &[u8],
    response: &[u8],
) -> AccessVerdict {
    let Some(status) = status_of(response) else {
        return AccessVerdict::Failed;
    };
    let (headers, _) = split_message(response);
    let to_login = (300..400).contains(&status)
        && header_values(headers, "location").any(|l| LOGIN_LOCATION.is_match(&l));
    if status == 401 || status == 403 || to_login {
        return AccessVerdict::Denied;
    }
    if Some(status) != original_status {
        return AccessVerdict::Different;
    }
    let body = body_of(response);
    if body == original_body {
        return AccessVerdict::Same;
    }
    // Pages that differ only by a timestamp or token are the same page.
    let (a, b) = (body.len().max(1), original_body.len().max(1));
    let difference = a.abs_diff(b) as f64 / a.max(b) as f64;
    if difference <= 0.02 {
        AccessVerdict::Same
    } else {
        AccessVerdict::Similar
    }
}

fn strip_credentials(mut request: Vec<u8>) -> Vec<u8> {
    for name in CREDENTIAL_HEADERS {
        while let Some(stripped) = remove_header(&request, name) {
            request = stripped;
        }
    }
    request
}

struct AccessWork {
    queue: VecDeque<Planned>,
    total: u64,
}

impl JobWork for AccessWork {
    fn next(&mut self) -> Option<Planned> {
        self.queue.pop_front()
    }

    fn total(&self) -> u64 {
        self.total
    }

    fn inspector(&self) -> Inspector {
        Arc::new(|_| (Vec::new(), Vec::new()))
    }
}

/// One captured request and how each role fared with it.
#[derive(Debug, Clone, Serialize)]
pub struct AccessRow {
    pub exchange: ExchangeId,
    pub method: String,
    pub url: String,
    pub original_status: Option<u16>,
    pub cells: Vec<AccessCell>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AccessCell {
    /// A role name, or `anonymous`.
    pub role: String,
    pub status: Option<u16>,
    pub length: Option<u64>,
    pub verdict: AccessVerdict,
    /// The exchange this send recorded.
    pub exchange: Option<ExchangeId>,
}

impl Krypton {
    /// In-scope requests from history worth testing: one per method and
    /// URL, newest first, leaving out those sent by Intruder, the scanner
    /// and access tests, and methods that change data unless asked for.
    pub fn candidate_requests(
        &self,
        query: &TrafficQuery,
        include_unsafe: bool,
    ) -> Result<Vec<ExchangeRecord>> {
        let mut query = query.clone();
        query.in_scope_only = true;
        let wanted = query.limit.clamp(1, 500) as usize;
        query.limit = 500;
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for record in self.search_traffic(&query)? {
            let method = record.method.to_ascii_uppercase();
            if matches!(
                record.source,
                Source::Intruder | Source::Access | Source::Scanner
            ) || record.response_blob.is_none()
                || method == "CONNECT"
            {
                continue;
            }
            // GraphQL operations all go to one URL: each is told apart by
            // its body, and one that only reads is as safe as a GET.
            let graphql = if method == "POST" {
                let request = self.store().blob(record.request_blob)?;
                crate::graphql::is_graphql_read(&request).then(|| {
                    String::from_utf8_lossy(crate::sitemap::split_message(&request).1).into_owned()
                })
            } else {
                None
            };
            if (!include_unsafe && graphql.is_none() && !SAFE_METHODS.contains(&method.as_str()))
                || !seen.insert((method, record.url.clone(), graphql))
            {
                continue;
            }
            out.push(record);
            if out.len() == wanted {
                break;
            }
        }
        Ok(out)
    }

    /// Checks an access-control test and records it as a job. Run it with
    /// [`StartedJob::run`].
    pub fn start_access_test(
        &self,
        actor: &Actor,
        name: &str,
        spec: &AccessSpec,
        limits: JobLimits,
        options: ClientOptions,
    ) -> Result<StartedJob> {
        if matches!(actor, Actor::Mcp(_)) {
            return Err(AppError::NotPermitted(
                "MCP clients cannot send as roles, which hold credentials".into(),
            ));
        }
        for role in &spec.roles {
            self.role(actor, role)?;
        }
        let mut identities: Vec<Option<String>> = spec.roles.iter().cloned().map(Some).collect();
        if spec.anonymous {
            identities.push(None);
        }
        if identities.is_empty() {
            return Err(AppError::Invalid(
                "choose at least one role, or sending with no credentials".into(),
            ));
        }

        let store = self.store();
        let mut queue = VecDeque::new();
        let mut skipped = 0u32;
        for id in &spec.exchanges {
            let record = self.exchange(*id)?;
            let method = record.method.to_ascii_uppercase();
            if method == "CONNECT"
                || record.request_truncated
                || (!spec.include_unsafe && !SAFE_METHODS.contains(&method.as_str()))
            {
                skipped += 1;
                continue;
            }
            let request = strip_credentials(store.blob(record.request_blob)?);
            let original = record.response_blob.map(|b| store.blob(b)).transpose()?;
            let original_body = Arc::new(original.as_deref().map(body_of).unwrap_or_default());
            let original_status = record.status_code;
            let scheme = if record.url.starts_with("https://") {
                "https"
            } else {
                "http"
            };
            let target = format!("{scheme}://{}:{}", record.host, record.port);
            for identity in &identities {
                let body = Arc::clone(&original_body);
                let inspect: Inspector = Arc::new(move |response: &[u8]| {
                    let v = verdict(original_status, &body, response);
                    (
                        vec![v == AccessVerdict::Same],
                        vec![Some(v.as_str().to_string())],
                    )
                });
                queue.push_back(Planned {
                    target: target.clone(),
                    request: request.clone(),
                    payloads: vec![
                        record.id.to_string(),
                        identity.clone().unwrap_or_else(|| ANONYMOUS.to_string()),
                    ],
                    role: identity.clone(),
                    inspect: Some(inspect),
                });
            }
        }
        if queue.is_empty() {
            return Err(AppError::Invalid(format!(
                "none of the {} exchanges can be sent again; methods that change data are \
                 skipped unless unsafe methods are included",
                spec.exchanges.len()
            )));
        }
        let total = u64::try_from(queue.len()).unwrap_or(u64::MAX);
        let name = if name.trim().is_empty() {
            format!(
                "access test of {} requests as {} identities",
                spec.exchanges.len() - skipped as usize,
                identities.len()
            )
        } else {
            name.trim().to_string()
        };
        let plan = JobPlan {
            kind: "access",
            name,
            source: Source::Access,
            target: format!("{} exchanges", spec.exchanges.len()),
            spec: serde_json::to_string(spec).map_err(|e| AppError::Invalid(e.to_string()))?,
            work: Box::new(AccessWork { queue, total }),
            settle: None,
        };
        self.start_job(actor, plan, limits, options)
    }

    /// The results of an access-control test, one row per request with a
    /// cell per role.
    pub fn access_matrix(&self, id: uuid::Uuid) -> Result<Vec<AccessRow>> {
        let job = self.job(id)?;
        if job.kind != "access" {
            return Err(AppError::Invalid(format!(
                "job {id} is not an access-control test"
            )));
        }
        let mut rows: Vec<AccessRow> = Vec::new();
        let mut offset = 0;
        loop {
            let page = self.store().job_results(
                id,
                &ResultQuery {
                    limit: 1000,
                    offset,
                    ..Default::default()
                },
            )?;
            if page.is_empty() {
                break;
            }
            offset += 1000;
            for result in page {
                let Some(exchange) = result
                    .payloads
                    .first()
                    .and_then(|e| e.parse::<ExchangeId>().ok())
                else {
                    continue;
                };
                let role = result.payloads.get(1).cloned().unwrap_or_default();
                let verdict = result
                    .extracts
                    .first()
                    .cloned()
                    .flatten()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(AccessVerdict::Failed);
                let cell = AccessCell {
                    role,
                    status: result.status,
                    length: result.length,
                    verdict,
                    exchange: result.exchange,
                };
                match rows.iter_mut().find(|r| r.exchange == exchange) {
                    Some(row) => row.cells.push(cell),
                    None => {
                        let record = self.exchange(exchange)?;
                        rows.push(AccessRow {
                            exchange,
                            method: record.method,
                            url: record.url,
                            original_status: record.status_code,
                            cells: vec![cell],
                        });
                    }
                }
            }
        }
        Ok(rows)
    }

    /// The spec an access-control test was started with.
    pub fn access_spec(&self, id: uuid::Uuid) -> Result<AccessSpec> {
        let job = self.job(id)?;
        if job.kind != "access" {
            return Err(AppError::Invalid(format!(
                "job {id} is not an access-control test"
            )));
        }
        let spec = self
            .store()
            .job_spec(id)?
            .ok_or_else(|| AppError::NotFound(format!("no job with id {id}")))?;
        serde_json::from_str(&spec).map_err(|e| AppError::Invalid(format!("stored spec: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdicts_compare_with_the_original() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nalice";
        assert_eq!(verdict(Some(200), b"alice", ok), AccessVerdict::Same);
        assert_eq!(
            verdict(Some(200), b"bob's page, much longer", ok),
            AccessVerdict::Similar
        );
        assert_eq!(
            verdict(Some(200), b"alice", b"HTTP/1.1 403 Forbidden\r\n\r\n"),
            AccessVerdict::Denied
        );
        assert_eq!(
            verdict(
                Some(200),
                b"alice",
                b"HTTP/1.1 302 Found\r\nLocation: /login?next=/me\r\n\r\n"
            ),
            AccessVerdict::Denied
        );
        assert_eq!(
            verdict(Some(200), b"alice", b"HTTP/1.1 500 Oops\r\n\r\n"),
            AccessVerdict::Different
        );
        assert_eq!(verdict(Some(200), b"alice", b""), AccessVerdict::Failed);
    }

    #[test]
    fn credentials_are_removed_before_sending_as_someone_else() {
        let request = b"GET /me HTTP/1.1\r\nHost: a\r\nCookie: sid=1\r\nAuthorization: Bearer t\r\nAccept: */*\r\n\r\n".to_vec();
        assert_eq!(
            strip_credentials(request),
            b"GET /me HTTP/1.1\r\nHost: a\r\nAccept: */*\r\n\r\n"
        );
    }
}
