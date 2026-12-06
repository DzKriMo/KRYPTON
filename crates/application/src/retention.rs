//! History retention (ADR 0024): how long traffic is kept, and removing
//! what is older. Exchanges that are evidence of a finding or hypothesis,
//! or sends in a Repeater tab, are always kept.

use std::time::Duration;

use krypton_domain::{Actor, AuditEvent, AuditOutcome};
use krypton_storage::{PruneRule, Pruned};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tracing::warn;

use crate::service::{AppError, Krypton};

type Result<T> = std::result::Result<T, AppError>;

const POLICY_KEY: &str = "retention";
/// How often a running proxy applies the policy.
const EVERY: Duration = Duration::from_secs(3600);

/// How much history a project keeps. Each limit is optional; an exchange
/// goes when any limit says so.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    /// Remove exchanges older than this many days.
    pub max_age_days: Option<u32>,
    /// Remove out-of-scope exchanges older than this many days, usually
    /// sooner than the rest.
    pub out_of_scope_days: Option<u32>,
    /// Keep at most this many exchanges, the newest.
    pub max_exchanges: Option<u64>,
}

impl RetentionPolicy {
    fn check(&self) -> Result<()> {
        if self.max_age_days.is_none()
            && self.out_of_scope_days.is_none()
            && self.max_exchanges.is_none()
        {
            return Err(AppError::Invalid(
                "a retention policy needs at least one limit".into(),
            ));
        }
        if self.max_age_days == Some(0) || self.out_of_scope_days == Some(0) {
            return Err(AppError::Invalid("days must be at least 1".into()));
        }
        if self.max_exchanges.is_some_and(|n| n < 100) {
            return Err(AppError::Invalid("keep at least 100 exchanges".into()));
        }
        Ok(())
    }

    fn rule(&self, now: OffsetDateTime) -> PruneRule {
        let days = |d: u32| now - time::Duration::days(i64::from(d));
        PruneRule {
            before: self.max_age_days.map(days),
            out_of_scope_before: self.out_of_scope_days.map(days),
            keep_newest: self.max_exchanges,
        }
    }

    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        if let Some(d) = self.max_age_days {
            parts.push(format!("exchanges older than {d} days"));
        }
        if let Some(d) = self.out_of_scope_days {
            parts.push(format!("out-of-scope exchanges older than {d} days"));
        }
        if let Some(n) = self.max_exchanges {
            parts.push(format!("all but the newest {n} exchanges"));
        }
        format!("remove {}", parts.join(", and "))
    }
}

/// What a prune did, or would do.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct PruneSummary {
    pub exchanges: u64,
    /// Matched but kept as evidence or in Repeater.
    pub kept: u64,
    /// Bytes of message storage freed (or that would be).
    pub bytes: u64,
    /// Stray or unreferenced blob files removed.
    pub stray_files: u64,
    pub dry_run: bool,
}

impl Krypton {
    pub fn retention_policy(&self) -> Result<Option<RetentionPolicy>> {
        self.store()
            .setting(POLICY_KEY)?
            .map(|text| {
                serde_json::from_str(&text)
                    .map_err(|e| AppError::Invalid(format!("stored retention policy: {e}")))
            })
            .transpose()
    }

    /// Sets or clears the policy. Only a person may: it deletes data.
    pub fn set_retention_policy(
        &self,
        actor: &Actor,
        policy: Option<RetentionPolicy>,
    ) -> Result<()> {
        if actor.is_agent() {
            return Err(AppError::NotPermitted(
                "only a person can set how long history is kept".into(),
            ));
        }
        let detail = match &policy {
            Some(p) => {
                p.check()?;
                self.store().set_setting(
                    POLICY_KEY,
                    &serde_json::to_string(p).map_err(|e| AppError::Invalid(e.to_string()))?,
                )?;
                p.describe()
            }
            None => {
                self.store().clear_setting(POLICY_KEY)?;
                "keep everything".into()
            }
        };
        self.audit(
            AuditEvent::now(actor, "history.retention", AuditOutcome::Allowed).with_detail(detail),
        )?;
        Ok(())
    }

    /// Removes history the policy says to remove, then blob files nothing
    /// refers to. With `dry_run`, only counts. Audited.
    pub fn prune_history(
        &self,
        actor: &Actor,
        policy: &RetentionPolicy,
        dry_run: bool,
    ) -> Result<PruneSummary> {
        if actor.is_agent() {
            return Err(AppError::NotPermitted(
                "only a person can remove history".into(),
            ));
        }
        policy.check()?;
        let store = self.store();
        let Pruned {
            exchanges,
            kept,
            bytes,
        } = store.prune(&policy.rule(OffsetDateTime::now_utc()), dry_run)?;
        let (stray_files, stray_bytes) = store.clean_blobs(dry_run)?;
        if !dry_run && exchanges > 0 {
            self.reindex()?;
            store.vacuum()?;
        }
        let summary = PruneSummary {
            exchanges,
            kept,
            bytes: bytes + stray_bytes,
            stray_files,
            dry_run,
        };
        if !dry_run {
            self.audit(
                AuditEvent::now(actor, "history.prune", AuditOutcome::Allowed).with_detail(
                    format!(
                        "{}: {exchanges} exchanges removed, {kept} kept as evidence, \
                         {stray_files} stray files, {} bytes",
                        policy.describe(),
                        summary.bytes
                    ),
                ),
            )?;
        }
        Ok(summary)
    }

    /// Applies the project's policy, if it has one.
    pub fn apply_retention(&self, actor: &Actor) -> Result<Option<PruneSummary>> {
        match self.retention_policy()? {
            Some(policy) => self.prune_history(actor, &policy, false).map(Some),
            None => Ok(None),
        }
    }

    /// Applies the policy now and then every hour, for as long as the
    /// returned task runs. Meant for a running proxy.
    pub fn spawn_retention(&self, actor: Actor) -> tokio::task::JoinHandle<()> {
        let app = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(EVERY);
            loop {
                tick.tick().await;
                let app = app.clone();
                let actor = actor.clone();
                let done = tokio::task::spawn_blocking(move || app.apply_retention(&actor)).await;
                match done {
                    Ok(Err(e)) => warn!("could not apply the retention policy: {e}"),
                    Err(e) => warn!("retention task failed: {e}"),
                    Ok(Ok(_)) => {}
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policies_need_a_sensible_limit() {
        assert!(RetentionPolicy::default().check().is_err());
        assert!(
            RetentionPolicy {
                max_age_days: Some(0),
                ..Default::default()
            }
            .check()
            .is_err()
        );
        assert!(
            RetentionPolicy {
                max_exchanges: Some(10),
                ..Default::default()
            }
            .check()
            .is_err()
        );
        let p = RetentionPolicy {
            max_age_days: Some(30),
            out_of_scope_days: Some(7),
            max_exchanges: None,
        };
        assert!(p.check().is_ok());
        assert_eq!(
            p.describe(),
            "remove exchanges older than 30 days, and out-of-scope exchanges older than 7 days"
        );
    }
}
