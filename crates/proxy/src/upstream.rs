//! Reaching servers through another proxy (ADR 0011): HTTP proxies with
//! CONNECT, and SOCKS5 with optional username and password. Every
//! upstream connection, plain or TLS, proxy or Repeater, goes through
//! [`UpstreamProxy::connect`] when one is configured. DNS is resolved by
//! the upstream proxy, so the target name is never looked up locally.

use std::fmt;
use std::io::{Error, ErrorKind, Result};
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Most bytes accepted in an HTTP proxy's reply to CONNECT.
const MAX_CONNECT_REPLY: usize = 8 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamKind {
    Http,
    Socks5,
}

/// Another proxy to send traffic through.
#[derive(Clone, PartialEq, Eq)]
pub struct UpstreamProxy {
    pub kind: UpstreamKind,
    pub host: String,
    pub port: u16,
    pub credentials: Option<(String, String)>,
}

impl fmt::Debug for UpstreamProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print the password.
        write!(f, "UpstreamProxy({self})")
    }
}

impl fmt::Display for UpstreamProxy {
    /// `scheme://[user@]host:port`, without the password.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = match self.kind {
            UpstreamKind::Http => "http",
            UpstreamKind::Socks5 => "socks5",
        };
        let user = self
            .credentials
            .as_ref()
            .map(|(u, _)| format!("{u}@"))
            .unwrap_or_default();
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        write!(f, "{scheme}://{user}{host}:{}", self.port)
    }
}

impl FromStr for UpstreamProxy {
    type Err = String;

    /// Parses `http://[user:pass@]host:port` or `socks5://...`.
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let url = url::Url::parse(s.trim())
            .map_err(|e| format!("`{s}` is not a proxy URL like socks5://127.0.0.1:1080: {e}"))?;
        let kind = match url.scheme() {
            "http" => UpstreamKind::Http,
            "socks5" | "socks5h" => UpstreamKind::Socks5,
            other => {
                return Err(format!(
                    "unsupported proxy scheme `{other}`; use http:// or socks5://"
                ));
            }
        };
        let host = url
            .host_str()
            .ok_or_else(|| format!("`{s}` has no host"))?
            .trim_matches(['[', ']'])
            .to_string();
        let port = url
            .port()
            .or(match kind {
                UpstreamKind::Http => Some(8080),
                UpstreamKind::Socks5 => Some(1080),
            })
            .unwrap_or_default();
        if url.path() != "/" && !url.path().is_empty() {
            return Err(format!("`{s}` should not have a path"));
        }
        let decode = |part: &str| {
            percent_encoding::percent_decode_str(part)
                .decode_utf8_lossy()
                .into_owned()
        };
        let credentials = (!url.username().is_empty()).then(|| {
            (
                decode(url.username()),
                url.password().map(decode).unwrap_or_default(),
            )
        });
        Ok(Self {
            kind,
            host,
            port,
            credentials,
        })
    }
}

fn refused(message: impl Into<String>) -> Error {
    Error::new(ErrorKind::ConnectionRefused, message.into())
}

impl UpstreamProxy {
    /// Opens a connection to `host:port` through this proxy. The returned
    /// stream carries bytes straight to the target.
    pub async fn connect(&self, host: &str, port: u16) -> Result<TcpStream> {
        let mut stream = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(|e| {
                Error::new(
                    e.kind(),
                    format!("could not reach upstream proxy {self}: {e}"),
                )
            })?;
        match self.kind {
            UpstreamKind::Http => self.http_connect(&mut stream, host, port).await?,
            UpstreamKind::Socks5 => self.socks5_connect(&mut stream, host, port).await?,
        }
        Ok(stream)
    }

    async fn http_connect(&self, stream: &mut TcpStream, host: &str, port: u16) -> Result<()> {
        let authority = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        if let Some((user, pass)) = &self.credentials {
            let token = STANDARD.encode(format!("{user}:{pass}"));
            request.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
        }
        request.push_str("\r\n");
        stream.write_all(request.as_bytes()).await?;

        // Read the reply byte by byte so nothing after it is consumed.
        let mut reply = Vec::new();
        let mut byte = [0u8; 1];
        while !reply.ends_with(b"\r\n\r\n") && !reply.ends_with(b"\n\n") {
            if stream.read(&mut byte).await? == 0 {
                return Err(refused(format!(
                    "upstream proxy {self} closed the connection"
                )));
            }
            reply.push(byte[0]);
            if reply.len() > MAX_CONNECT_REPLY {
                return Err(refused(format!(
                    "upstream proxy {self} sent an oversized reply"
                )));
            }
        }
        let line = String::from_utf8_lossy(&reply);
        let line = line.lines().next().unwrap_or_default();
        let status: u16 = line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if !(200..300).contains(&status) {
            return Err(refused(format!(
                "upstream proxy {self} refused CONNECT {authority}: {line}"
            )));
        }
        Ok(())
    }

    async fn socks5_connect(&self, stream: &mut TcpStream, host: &str, port: u16) -> Result<()> {
        // Greeting: offer no authentication, and username and password if
        // we have them (RFC 1928, RFC 1929).
        let greeting: &[u8] = if self.credentials.is_some() {
            &[5, 2, 0, 2]
        } else {
            &[5, 1, 0]
        };
        stream.write_all(greeting).await?;
        let mut choice = [0u8; 2];
        stream.read_exact(&mut choice).await?;
        if choice[0] != 5 {
            return Err(refused(format!("{self} is not a SOCKS5 proxy")));
        }
        match choice[1] {
            0 => {}
            2 => {
                let (user, pass) = self
                    .credentials
                    .as_ref()
                    .ok_or_else(|| refused(format!("{self} asked for a password")))?;
                if user.len() > 255 || pass.len() > 255 {
                    return Err(refused(
                        "SOCKS5 usernames and passwords are limited to 255 bytes",
                    ));
                }
                let mut auth = vec![1, user.len() as u8];
                auth.extend_from_slice(user.as_bytes());
                auth.push(pass.len() as u8);
                auth.extend_from_slice(pass.as_bytes());
                stream.write_all(&auth).await?;
                let mut status = [0u8; 2];
                stream.read_exact(&mut status).await?;
                if status[1] != 0 {
                    return Err(refused(format!("{self} rejected the username or password")));
                }
            }
            _ => {
                return Err(refused(format!(
                    "{self} accepts none of the offered authentication methods"
                )));
            }
        }

        let mut request = vec![5, 1, 0];
        match host.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(ip)) => {
                request.push(1);
                request.extend_from_slice(&ip.octets());
            }
            Ok(std::net::IpAddr::V6(ip)) => {
                request.push(4);
                request.extend_from_slice(&ip.octets());
            }
            Err(_) => {
                if host.len() > 255 {
                    return Err(refused(
                        "host names sent to SOCKS5 are limited to 255 bytes",
                    ));
                }
                request.push(3);
                request.push(host.len() as u8);
                request.extend_from_slice(host.as_bytes());
            }
        }
        request.extend_from_slice(&port.to_be_bytes());
        stream.write_all(&request).await?;

        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).await?;
        if reply[1] != 0 {
            let reason = match reply[1] {
                1 => "general failure",
                2 => "not allowed by its rules",
                3 => "network unreachable",
                4 => "host unreachable",
                5 => "connection refused",
                6 => "TTL expired",
                7 => "command not supported",
                8 => "address type not supported",
                _ => "unknown error",
            };
            return Err(refused(format!(
                "upstream proxy {self} could not connect to {host}:{port}: {reason}"
            )));
        }
        // Skip the bound address, whose length depends on its type.
        let skip = match reply[3] {
            1 => 4,
            4 => 16,
            3 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                usize::from(len[0])
            }
            _ => return Err(refused(format!("{self} sent a malformed reply"))),
        };
        let mut rest = vec![0u8; skip + 2];
        stream.read_exact(&mut rest).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_urls_parse_and_hide_passwords() {
        let p: UpstreamProxy = "socks5://alice:s%40cret@127.0.0.1:9050"
            .parse()
            .expect("parse");
        assert_eq!(p.kind, UpstreamKind::Socks5);
        assert_eq!((p.host.as_str(), p.port), ("127.0.0.1", 9050));
        assert_eq!(
            p.credentials,
            Some(("alice".to_string(), "s@cret".to_string()))
        );
        assert_eq!(p.to_string(), "socks5://alice@127.0.0.1:9050");
        assert!(!format!("{p:?}").contains("cret"));

        let h: UpstreamProxy = "http://[::1]".parse().expect("parse");
        assert_eq!((h.host.as_str(), h.port), ("::1", 8080));
        assert_eq!(h.to_string(), "http://[::1]:8080");

        assert!("ftp://a:1".parse::<UpstreamProxy>().is_err());
        assert!("http://a:1/path".parse::<UpstreamProxy>().is_err());
        assert!("not a url".parse::<UpstreamProxy>().is_err());
    }
}
