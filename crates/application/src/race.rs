//! Race conditions (ADR 0031): one request sent many times at once, so a
//! check and the change it guards, such as a balance or a single-use code,
//! can be overtaken by a copy of the same request.

use std::collections::BTreeMap;

use krypton_domain::{Actor, AuditEvent, AuditOutcome, ExchangeId, ExchangeRecord, Source};
use krypton_proxy::client::{self, ClientOptions};
use serde::Serialize;

use crate::roles::apply_role;
use crate::service::{AppError, Krypton};

type Result<T> = std::result::Result<T, AppError>;

/// Most copies sent at once.
pub const MAX_RACE: u32 = 50;

/// What a race sends.
#[derive(Debug, Clone)]
pub struct RaceSpec {
    /// `scheme://host[:port]` to send to.
    pub target: String,
    /// The raw request, sent as written by every copy.
    pub request: Vec<u8>,
    /// How many copies, from 2 to [`MAX_RACE`].
    pub count: u32,
    /// Send with this role's headers and session, as it is now.
    pub role: Option<String>,
    /// The exchange the request came from, if any.
    pub parent: Option<ExchangeId>,
    /// Send every copy as a stream on one HTTP/2 connection, the final
    /// frames together, instead of on connections of their own. HTTPS
    /// targets that speak HTTP/2 only.
    pub http2: bool,
}

/// Responses that look the same: status and length.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RaceGroup {
    pub status: Option<u16>,
    pub length: Option<u64>,
    pub count: u32,
    /// The first exchange in the group, to open.
    pub example: ExchangeId,
}

#[derive(Debug, Clone, Serialize)]
pub struct RaceReport {
    pub exchanges: Vec<ExchangeRecord>,
    /// Kinds of response, most common first.
    pub groups: Vec<RaceGroup>,
    /// Milliseconds between the first and the last copy being released.
    pub spread_ms: u64,
}

impl Krypton {
    /// Sends `spec.count` copies of a request so their last bytes reach
    /// the server together, records each, and groups the responses. Only
    /// people may: it repeats a request that may change data.
    pub async fn race(
        &self,
        actor: &Actor,
        spec: &RaceSpec,
        options: &ClientOptions,
    ) -> Result<RaceReport> {
        if actor.is_agent() {
            return Err(AppError::NotPermitted(
                "only a person can send a request many times at once".into(),
            ));
        }
        if !(2..=MAX_RACE).contains(&spec.count) {
            return Err(AppError::Invalid(format!(
                "send between 2 and {MAX_RACE} copies"
            )));
        }
        let bytes = match &spec.role {
            Some(name) => {
                let role = self.role(actor, name)?;
                apply_role(&spec.request, &role.state, &role.definition.headers)
            }
            None => spec.request.clone(),
        };
        let prepared = (0..spec.count)
            .map(|_| client::prepare(&spec.target, &bytes, options.tls.clone()))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| AppError::Invalid(e.to_string()))?;
        let url = prepared[0].url().to_string();
        let decision = self.check_send(actor, "repeater.race", &url)?;

        let sent = if spec.http2 {
            client::send_together_h2(&prepared, options)
                .await
                .map_err(AppError::Invalid)?
        } else {
            client::send_together(&prepared, options).await
        };

        let mut exchanges = Vec::with_capacity(sent.len());
        for (prepared, sent) in prepared.iter().zip(&sent) {
            exchanges.push(self.record_sent(
                prepared,
                sent,
                Source::Repeater,
                None,
                spec.parent,
            )?);
        }
        let spread_ms = match (
            sent.iter().map(|s| s.started_at).min(),
            sent.iter().map(|s| s.started_at).max(),
        ) {
            (Some(first), Some(last)) => {
                u64::try_from((last - first).whole_milliseconds()).unwrap_or(0)
            }
            _ => 0,
        };
        let groups = group(&exchanges);
        self.audit(
            AuditEvent::now(actor, "repeater.race", AuditOutcome::Allowed)
                .with_target(url)
                .with_detail(format!(
                    "{} copies, {} kinds of response; scope policy version {}",
                    spec.count,
                    groups.len(),
                    decision.policy_version
                )),
        )?;
        Ok(RaceReport {
            exchanges,
            groups,
            spread_ms,
        })
    }
}

/// Groups exchanges by status and response length, most common first.
fn group(exchanges: &[ExchangeRecord]) -> Vec<RaceGroup> {
    let mut groups: BTreeMap<(Option<u16>, Option<u64>), RaceGroup> = BTreeMap::new();
    for e in exchanges {
        groups
            .entry((e.status_code, e.response_size))
            .and_modify(|g| g.count += 1)
            .or_insert(RaceGroup {
                status: e.status_code,
                length: e.response_size,
                count: 1,
                example: e.id,
            });
    }
    let mut out: Vec<RaceGroup> = groups.into_values().collect();
    out.sort_by_key(|g| std::cmp::Reverse(g.count));
    out
}
