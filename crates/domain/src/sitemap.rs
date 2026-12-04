//! Site map types (ADR 0007): endpoints derived from history.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::ExchangeId;

/// Where a parameter was seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamLocation {
    Query,
    /// `application/x-www-form-urlencoded` body.
    Form,
    Json,
    Multipart,
    Cookie,
}

impl ParamLocation {
    pub fn as_str(&self) -> &'static str {
        match self {
            ParamLocation::Query => "query",
            ParamLocation::Form => "form",
            ParamLocation::Json => "json",
            ParamLocation::Multipart => "multipart",
            ParamLocation::Cookie => "cookie",
        }
    }
}

impl fmt::Display for ParamLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ParamLocation {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "query" => Ok(ParamLocation::Query),
            "form" => Ok(ParamLocation::Form),
            "json" => Ok(ParamLocation::Json),
            "multipart" => Ok(ParamLocation::Multipart),
            "cookie" => Ok(ParamLocation::Cookie),
            other => Err(format!("unknown parameter location `{other}`")),
        }
    }
}

/// What identifies an endpoint: origin, method and path template.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct EndpointKey {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    /// The path with identifier-like segments replaced, such as
    /// `/users/{n}/orders`.
    pub path: String,
}

impl EndpointKey {
    /// `scheme://host[:port]`, leaving out the scheme's default port.
    pub fn origin(&self) -> String {
        let default = matches!(
            (self.scheme.as_str(), self.port),
            ("http", 80) | ("https", 443)
        );
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if default {
            format!("{}://{host}", self.scheme)
        } else {
            format!("{}://{host}:{}", self.scheme, self.port)
        }
    }
}

/// One exchange as the site map sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    pub key: EndpointKey,
    /// The full URL as captured.
    pub url: String,
    pub exchange: ExchangeId,
    pub at: OffsetDateTime,
    pub status: Option<u16>,
    /// Response media type without parameters, lowercased.
    pub content_type: Option<String>,
    /// Distinct parameter names seen in this exchange.
    pub params: Vec<(ParamLocation, String)>,
}

/// An endpoint with its counts, as listed in the site map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EndpointSummary {
    pub id: u64,
    #[serde(flatten)]
    pub key: EndpointKey,
    pub hits: u64,
    #[serde(with = "time::serde::rfc3339")]
    pub first_seen: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen: OffsetDateTime,
    pub last_exchange: ExchangeId,
    /// The most recent raw URL.
    pub last_url: String,
    /// Status codes and how often each was seen, lowest code first.
    pub statuses: Vec<(u16, u64)>,
    /// Response media types and how often each was seen.
    pub content_types: Vec<(String, u64)>,
    pub param_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EndpointParam {
    pub location: ParamLocation,
    pub name: String,
    /// Exchanges the name was seen in.
    pub count: u64,
}

/// An endpoint with its parameters and raw URLs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EndpointDetail {
    #[serde(flatten)]
    pub summary: EndpointSummary,
    pub params: Vec<EndpointParam>,
    /// Up to ten distinct raw URLs, oldest first.
    pub sample_urls: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(scheme: &str, host: &str, port: u16) -> EndpointKey {
        EndpointKey {
            scheme: scheme.into(),
            host: host.into(),
            port,
            method: "GET".into(),
            path: "/".into(),
        }
    }

    #[test]
    fn origins_leave_out_default_ports() {
        assert_eq!(key("https", "a.test", 443).origin(), "https://a.test");
        assert_eq!(key("http", "a.test", 8080).origin(), "http://a.test:8080");
        assert_eq!(key("http", "::1", 80).origin(), "http://[::1]");
    }

    #[test]
    fn locations_round_trip() {
        for l in [
            ParamLocation::Query,
            ParamLocation::Form,
            ParamLocation::Json,
            ParamLocation::Multipart,
            ParamLocation::Cookie,
        ] {
            assert_eq!(l.as_str().parse::<ParamLocation>(), Ok(l));
        }
    }
}
