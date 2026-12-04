use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Host;
use uuid::Uuid;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RuleError {
    #[error("`{0}` contains `*`; use a domain rule to match a domain and its subdomains")]
    Wildcard(String),
    #[error("`{0}` is not a valid host name")]
    InvalidHost(String),
    #[error("`{0}` is an IP address; use an IP rule instead")]
    IpGivenAsHost(String),
    #[error("`{0}` is not a valid IP address or CIDR network")]
    InvalidNetwork(String),
    #[error("path prefix `{0}` must start with `/`")]
    PathNotAbsolute(String),
    #[error("path prefix `{0}` must not contain `?`, `#`, `%`, `\\` or whitespace")]
    PathForbiddenChar(String),
    #[error("path prefix `{0}` must not contain `.` or `..` segments")]
    PathDotSegment(String),
    #[error("port 0 is not a valid port")]
    PortZero,
    #[error("unknown scheme `{0}`; expected `http` or `https`")]
    UnknownScheme(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Include,
    Exclude,
}

impl fmt::Display for RuleAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RuleAction::Include => "include",
            RuleAction::Exclude => "exclude",
        })
    }
}

/// URL scheme as far as scope is concerned. `ws` counts as `http` and
/// `wss` as `https`, because they reach the same origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub fn as_str(&self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
    }
}

impl fmt::Display for Scheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Scheme {
    type Err = RuleError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "http" => Ok(Scheme::Http),
            "https" => Ok(Scheme::Https),
            _ => Err(RuleError::UnknownScheme(s.to_string())),
        }
    }
}

/// How a rule matches the host part of a target.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "lowercase")]
pub enum HostMatcher {
    /// Exactly this host name and nothing else.
    Exact(String),
    /// This domain and every subdomain of it, on label boundaries.
    /// `example.com` matches `api.example.com` but not `badexample.com`.
    Domain(String),
    /// An IP address or CIDR network. Only matches targets written as IP
    /// literals; host names are never resolved during evaluation.
    Network(IpNet),
}

impl HostMatcher {
    pub fn exact(input: &str) -> Result<Self, RuleError> {
        normalize_domain(input).map(HostMatcher::Exact)
    }

    pub fn domain(input: &str) -> Result<Self, RuleError> {
        normalize_domain(input).map(HostMatcher::Domain)
    }

    pub fn network(input: &str) -> Result<Self, RuleError> {
        let trimmed = input.trim();
        let unbracketed = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed);
        if let Ok(net) = IpNet::from_str(unbracketed) {
            return Ok(HostMatcher::Network(net.trunc()));
        }
        IpAddr::from_str(unbracketed)
            .map(|ip| HostMatcher::Network(IpNet::from(canonical_ip(ip))))
            .map_err(|_| RuleError::InvalidNetwork(input.to_string()))
    }

    pub(crate) fn matches(&self, host: &crate::TargetHost) -> bool {
        use crate::TargetHost;
        match (self, host) {
            (HostMatcher::Exact(want), TargetHost::Domain(got)) => want == got,
            (HostMatcher::Domain(want), TargetHost::Domain(got)) => {
                got == want
                    || (got.len() > want.len()
                        && got.ends_with(want.as_str())
                        && got.as_bytes()[got.len() - want.len() - 1] == b'.')
            }
            (HostMatcher::Network(net), TargetHost::Ip(ip)) => net.contains(ip),
            _ => false,
        }
    }
}

impl fmt::Display for HostMatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostMatcher::Exact(h) => write!(f, "host {h}"),
            HostMatcher::Domain(d) => write!(f, "domain {d} and its subdomains"),
            HostMatcher::Network(n) => write!(f, "network {n}"),
        }
    }
}

/// Maps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to plain IPv4 so the
/// same host cannot be written two ways.
pub(crate) fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn normalize_domain(input: &str) -> Result<String, RuleError> {
    let trimmed = input.trim();
    if trimmed.contains('*') {
        return Err(RuleError::Wildcard(input.to_string()));
    }
    // Host::parse applies the same IDNA and lowercase rules as URL parsing,
    // so a rule and a target written differently still compare equal.
    match Host::parse(trimmed) {
        Ok(Host::Domain(d)) => {
            let d = d.strip_suffix('.').unwrap_or(&d);
            if d.split('.').any(str::is_empty) {
                return Err(RuleError::InvalidHost(input.to_string()));
            }
            Ok(d.to_string())
        }
        Ok(Host::Ipv4(_) | Host::Ipv6(_)) => Err(RuleError::IpGivenAsHost(input.to_string())),
        Err(_) => Err(RuleError::InvalidHost(input.to_string())),
    }
}

/// A validated path prefix. Matching happens on whole segments: `/api`
/// matches `/api` and `/api/users` but not `/apiv2`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PathPrefix(String);

impl PathPrefix {
    pub fn parse(input: &str) -> Result<Self, RuleError> {
        if !input.starts_with('/') {
            return Err(RuleError::PathNotAbsolute(input.to_string()));
        }
        if input
            .chars()
            .any(|c| matches!(c, '?' | '#' | '%' | '\\') || c.is_whitespace())
        {
            return Err(RuleError::PathForbiddenChar(input.to_string()));
        }
        if input.split('/').any(|seg| seg == "." || seg == "..") {
            return Err(RuleError::PathDotSegment(input.to_string()));
        }
        let trimmed = input.trim_end_matches('/');
        Ok(PathPrefix(if trimmed.is_empty() {
            "/".to_string()
        } else {
            trimmed.to_string()
        }))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn matches(&self, path: &str, ignore_case: bool) -> bool {
        let prefix = self.0.as_str();
        if prefix == "/" {
            return true;
        }
        let (prefix, path) = if ignore_case {
            (prefix.to_ascii_lowercase(), path.to_ascii_lowercase())
        } else {
            (prefix.to_string(), path.to_string())
        };
        path == prefix
            || (path.starts_with(&prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
    }
}

impl TryFrom<String> for PathPrefix {
    type Error = RuleError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        PathPrefix::parse(&value)
    }
}

impl From<PathPrefix> for String {
    fn from(value: PathPrefix) -> Self {
        value.0
    }
}

/// One include or exclude rule. Fields left as `None` match anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeRule {
    pub id: Uuid,
    pub action: RuleAction,
    pub scheme: Option<Scheme>,
    pub host: HostMatcher,
    pub port: Option<u16>,
    pub path: Option<PathPrefix>,
}

impl ScopeRule {
    pub fn new(action: RuleAction, host: HostMatcher) -> Self {
        Self {
            id: Uuid::new_v4(),
            action,
            scheme: None,
            host,
            port: None,
            path: None,
        }
    }

    pub fn include(host: HostMatcher) -> Self {
        Self::new(RuleAction::Include, host)
    }

    pub fn exclude(host: HostMatcher) -> Self {
        Self::new(RuleAction::Exclude, host)
    }

    pub fn with_scheme(mut self, scheme: Scheme) -> Self {
        self.scheme = Some(scheme);
        self
    }

    pub fn with_port(mut self, port: u16) -> Result<Self, RuleError> {
        if port == 0 {
            return Err(RuleError::PortZero);
        }
        self.port = Some(port);
        Ok(self)
    }

    pub fn with_path(mut self, path: PathPrefix) -> Self {
        self.path = Some(path);
        self
    }
}

impl fmt::Display for ScopeRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.action, self.host)?;
        if let Some(scheme) = self.scheme {
            write!(f, ", scheme {scheme}")?;
        }
        if let Some(port) = self.port {
            write!(f, ", port {port}")?;
        }
        if let Some(path) = &self.path {
            write!(f, ", path {}", path.as_str())?;
        }
        Ok(())
    }
}
