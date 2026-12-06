use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{BlobId, ExchangeId};

/// Which part of KRYPTON produced an exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Proxy,
    Repeater,
    Crawler,
    Scanner,
    Intruder,
    Mcp,
    /// Access-control testing (ADR 0017).
    Access,
}

impl Source {
    pub fn as_str(&self) -> &'static str {
        match self {
            Source::Proxy => "proxy",
            Source::Repeater => "repeater",
            Source::Crawler => "crawler",
            Source::Scanner => "scanner",
            Source::Intruder => "intruder",
            Source::Mcp => "mcp",
            Source::Access => "access",
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Source {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "proxy" => Ok(Source::Proxy),
            "repeater" => Ok(Source::Repeater),
            "crawler" => Ok(Source::Crawler),
            "scanner" => Ok(Source::Scanner),
            "intruder" => Ok(Source::Intruder),
            "mcp" => Ok(Source::Mcp),
            "access" => Ok(Source::Access),
            other => Err(format!("unknown exchange source `{other}`")),
        }
    }
}

/// Metadata for one HTTP exchange. The raw request and response bytes
/// live in the blob store and are referenced by id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExchangeRecord {
    pub id: ExchangeId,
    pub source: Source,
    pub method: String,
    /// The target as the client asked for it. For tunnels this is the
    /// `host:port` authority from the CONNECT line.
    pub url: String,
    pub host: String,
    pub port: u16,
    /// Protocol version string as seen on the wire, for example `HTTP/1.1`.
    pub protocol: String,
    pub request_blob: BlobId,
    pub request_size: u64,
    pub request_truncated: bool,
    /// The request as the client sent it, when a person edited it before
    /// it was forwarded. `request_blob` holds what was actually sent.
    pub original_request_blob: Option<BlobId>,
    pub original_request_size: Option<u64>,
    pub response_blob: Option<BlobId>,
    pub response_size: Option<u64>,
    pub response_truncated: bool,
    /// What the server sent, when match-and-replace rules changed the
    /// response before the client got it.
    pub original_response_blob: Option<BlobId>,
    pub original_response_size: Option<u64>,
    /// Match-and-replace rules that changed this exchange, and notes about
    /// rules that could not apply.
    pub rewrites: Vec<String>,
    /// The job that sent this exchange, such as an Intruder attack.
    pub job: Option<uuid::Uuid>,
    pub status_code: Option<u16>,
    #[serde(with = "time::serde::rfc3339")]
    pub started_at: OffsetDateTime,
    pub duration_ms: Option<u64>,
    pub in_scope: bool,
    pub error: Option<String>,
    /// The exchange this one was derived from, for example the captured
    /// request a Repeater send started from.
    pub parent: Option<ExchangeId>,
}

/// Filters for searching captured traffic. Empty fields match everything.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TrafficQuery {
    pub host: Option<String>,
    pub method: Option<String>,
    pub status: Option<u16>,
    /// Case-insensitive substring match on the URL.
    pub url_contains: Option<String>,
    pub in_scope_only: bool,
    pub limit: u32,
    pub offset: u32,
}
