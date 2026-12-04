use std::fmt;
use std::net::IpAddr;

use percent_encoding::percent_decode_str;
use thiserror::Error;
use url::{Host, Url};

use crate::Scheme;
use crate::rule::canonical_ip;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TargetError {
    #[error("`{input}` is not a valid absolute URL: {reason}")]
    Malformed { input: String, reason: String },
    #[error("scheme `{0}` is not supported; only http, https, ws and wss can be in scope")]
    UnsupportedScheme(String),
    #[error("`{0}` has no host")]
    MissingHost(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetHost {
    /// Lowercase ASCII (punycode) domain without a trailing dot.
    Domain(String),
    Ip(IpAddr),
}

impl fmt::Display for TargetHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TargetHost::Domain(d) => f.write_str(d),
            TargetHost::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]"),
            TargetHost::Ip(ip) => write!(f, "{ip}"),
        }
    }
}

/// A URL reduced to what scope rules look at.
///
/// Parsing follows the WHATWG URL standard, which already resolves
/// alternate IPv4 notations (`0x7f.1`), IDNA, letter case in hosts,
/// userinfo tricks (`http://good@evil/`) and `.`/`..` path segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub scheme: Scheme,
    pub host: TargetHost,
    pub port: u16,
    /// The path exactly as the URL parser serialized it.
    pub path: String,
}

impl Target {
    pub fn parse(input: &str) -> Result<Self, TargetError> {
        let url = Url::parse(input.trim()).map_err(|e| TargetError::Malformed {
            input: input.to_string(),
            reason: e.to_string(),
        })?;
        Self::from_url(&url)
    }

    pub fn from_url(url: &Url) -> Result<Self, TargetError> {
        let scheme = match url.scheme() {
            "http" | "ws" => Scheme::Http,
            "https" | "wss" => Scheme::Https,
            other => return Err(TargetError::UnsupportedScheme(other.to_string())),
        };
        let host = match url.host() {
            Some(Host::Domain(d)) => {
                TargetHost::Domain(d.strip_suffix('.').unwrap_or(d).to_ascii_lowercase())
            }
            Some(Host::Ipv4(ip)) => TargetHost::Ip(IpAddr::V4(ip)),
            Some(Host::Ipv6(ip)) => TargetHost::Ip(canonical_ip(IpAddr::V6(ip))),
            None => return Err(TargetError::MissingHost(url.to_string())),
        };
        let port = url
            .port_or_known_default()
            .ok_or_else(|| TargetError::MissingHost(url.to_string()))?;
        let path = if url.path().is_empty() {
            "/".to_string()
        } else {
            url.path().to_string()
        };
        Ok(Target {
            scheme,
            host,
            port,
            path,
        })
    }

    /// The path as a lenient server might read it: percent-decoded,
    /// backslashes treated as slashes, `;` segment parameters dropped,
    /// repeated slashes collapsed and dot segments resolved.
    pub fn lenient_path(&self) -> String {
        let decoded = percent_decode_str(&self.path)
            .decode_utf8_lossy()
            .replace('\\', "/");
        let mut segments: Vec<&str> = Vec::new();
        for raw in decoded.split('/') {
            let seg = raw.split(';').next().unwrap_or("");
            match seg {
                "" | "." => {}
                ".." => {
                    segments.pop();
                }
                s => segments.push(s),
            }
        }
        let mut out = String::from("/");
        out.push_str(&segments.join("/"));
        if decoded.ends_with('/') && out.len() > 1 {
            out.push('/');
        }
        out
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}://{}:{}{}",
            self.scheme, self.host, self.port, self.path
        )
    }
}
