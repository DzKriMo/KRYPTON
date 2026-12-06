//! Scanner findings (ADR 0018).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::ExchangeId;

macro_rules! text_enum {
    ($name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        impl $name {
            pub fn as_str(&self) -> &'static str {
                match self { $($name::$variant => $text),+ }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = String;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                match s {
                    $($text => Ok($name::$variant),)+
                    other => Err(format!(
                        "unknown {} `{other}`; expected one of: {}",
                        stringify!($name).to_lowercase(),
                        [$($text),+].join(", ")
                    )),
                }
            }
        }
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

pub(crate) use text_enum;

text_enum!(Severity {
    Info => "info",
    Low => "low",
    Medium => "medium",
    High => "high",
    Critical => "critical",
});

/// How sure the check is. Each check's standard says which it may claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// A sign worth a look, not a demonstration.
    Tentative,
    /// The evidence shows it, short of exploiting it.
    Firm,
    /// Demonstrated by the application's own behaviour.
    Certain,
}

text_enum!(Confidence {
    Tentative => "tentative",
    Firm => "firm",
    Certain => "certain",
});

/// What a person decided about a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Open,
    Confirmed,
    FalsePositive,
    Fixed,
}

text_enum!(FindingStatus {
    Open => "open",
    Confirmed => "confirmed",
    FalsePositive => "false_positive",
    Fixed => "fixed",
});

/// A piece of a message that shows the issue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub exchange: Option<ExchangeId>,
    /// `request` or `response`.
    pub part: String,
    /// The text that shows it, shortened.
    pub snippet: String,
}

/// What one check saw in one place. Sightings of the same issue in the
/// same place, by the same `key`, become one finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sighting {
    /// The check's id, such as `cookie-without-httponly`.
    pub check: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub host: String,
    /// Where it applies: a path template such as `GET /users/{n}`, or `*`
    /// for the whole host.
    pub location: String,
    /// What makes it distinct within that place, such as a cookie name.
    pub detail: String,
    pub description: String,
    pub remediation: String,
    pub reproduction: Vec<String>,
    pub evidence: Vec<Evidence>,
}

impl Sighting {
    /// The identity findings are merged on.
    pub fn key(&self) -> String {
        format!(
            "{}|{}|{}|{}",
            self.check, self.host, self.location, self.detail
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: Uuid,
    pub check: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub host: String,
    pub location: String,
    pub detail: String,
    pub description: String,
    pub remediation: String,
    pub reproduction: Vec<String>,
    /// The first few pieces of evidence.
    pub evidence: Vec<Evidence>,
    /// How many times it has been seen.
    pub count: u64,
    pub status: FindingStatus,
    #[serde(with = "time::serde::rfc3339")]
    pub first_seen: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen: OffsetDateTime,
}

/// Which findings to list.
#[derive(Debug, Clone, Default)]
pub struct FindingQuery {
    pub min_severity: Option<Severity>,
    pub status: Option<FindingStatus>,
    pub host: Option<String>,
    pub check: Option<String>,
    pub limit: u32,
    pub offset: u32,
}

/// Where the callback server for out-of-band checks is (ADR 0020).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallbackConfig {
    /// Where KRYPTON polls, such as `https://oast.example.com`. Probes that
    /// need an HTTP address use it too when there is no domain.
    pub server: String,
    /// The token the server was started with.
    pub token: String,
    /// The domain whose name server is the callback server, such as
    /// `oast.example.com`. Without it, probes use the server's address and
    /// DNS lookups are not heard.
    #[serde(default)]
    pub domain: Option<String>,
    /// The address probes send the application to, when it reaches the
    /// server by another name than KRYPTON does (a container reaching
    /// the host, a server behind NAT). Defaults to `server`.
    #[serde(default)]
    pub probe_url: Option<String>,
    /// How long a scan waits after its last probe before it polls.
    #[serde(default = "default_wait")]
    pub wait_seconds: u64,
}

fn default_wait() -> u64 {
    10
}

/// A probe sent with a callback id, waiting to be heard from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallbackProbe {
    pub id: String,
    /// What to record if the id is heard. Evidence of the callback is added
    /// to it.
    pub sighting: Sighting,
    #[serde(with = "time::serde::rfc3339")]
    pub sent_at: OffsetDateTime,
}
