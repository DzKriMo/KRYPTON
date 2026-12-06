//! Upstream servers: parsing where they are and opening connections.
//! Shared by the proxy and the outbound client.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use krypton_tls::rustls::ClientConfig;
use krypton_tls::rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::{Host, Url};

use crate::io::timed;
use crate::stream::BoxStream;
use crate::upstream::UpstreamProxy;

pub(crate) enum ConnectAddr {
    Name(String, u16),
    Ip(SocketAddr),
}

impl ConnectAddr {
    /// Opens a TCP connection, directly or through `upstream`.
    pub async fn connect(&self, upstream: Option<&UpstreamProxy>) -> std::io::Result<TcpStream> {
        match (upstream, self) {
            (None, ConnectAddr::Name(name, port)) => {
                TcpStream::connect((name.as_str(), *port)).await
            }
            (None, ConnectAddr::Ip(addr)) => TcpStream::connect(addr).await,
            (Some(proxy), ConnectAddr::Name(name, port)) => proxy.connect(name, *port).await,
            (Some(proxy), ConnectAddr::Ip(addr)) => {
                proxy.connect(&addr.ip().to_string(), addr.port()).await
            }
        }
    }
}

/// Why a connection to an origin could not be opened, with the status a
/// proxy should answer with.
pub(crate) struct ConnectError {
    pub status: u16,
    pub message: String,
}

/// An upstream server and how to reach it.
pub(crate) struct Origin {
    /// Host as it appears in URLs; IPv6 addresses keep their brackets.
    pub host: String,
    pub port: u16,
    pub addr: ConnectAddr,
    /// Set for HTTPS origins: the name to verify and the client settings.
    pub tls: Option<(ServerName<'static>, Arc<ClientConfig>)>,
}

impl Origin {
    pub async fn connect(
        &self,
        timeout: Duration,
        upstream: Option<&UpstreamProxy>,
    ) -> Result<BoxStream, ConnectError> {
        let (host, port) = (&self.host, self.port);
        let tcp = match timed(timeout, self.addr.connect(upstream)).await {
            Ok(tcp) => tcp,
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                return Err(ConnectError {
                    status: 504,
                    message: format!("timed out connecting to {host}:{port}"),
                });
            }
            Err(e) => {
                return Err(ConnectError {
                    status: 502,
                    message: format!("could not connect to {host}:{port}: {e}"),
                });
            }
        };
        let Some((name, tls_config)) = &self.tls else {
            return Ok(Box::new(tcp));
        };
        let connector = TlsConnector::from(Arc::clone(tls_config));
        let tls = timed(timeout, connector.connect(name.clone(), tcp))
            .await
            .map_err(|e| ConnectError {
                status: 502,
                message: format!("TLS handshake with {host}:{port} failed: {e}"),
            })?;
        Ok(Box::new(tls))
    }
}

/// Opens a verified TLS connection to `addr`, keeping the concrete stream
/// type so the caller can see which protocol the server chose through ALPN.
pub(crate) async fn connect_tls(
    addr: &ConnectAddr,
    name: ServerName<'static>,
    config: Arc<ClientConfig>,
    timeout: Duration,
    upstream: Option<&UpstreamProxy>,
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let tcp = timed(timeout, addr.connect(upstream)).await?;
    timed(timeout, TlsConnector::from(config).connect(name, tcp)).await
}

/// Parses `host[:port]`, using the URL parser so hosts are handled the same
/// way as everywhere else in KRYPTON.
pub(crate) fn parse_authority(
    authority: &str,
    default_port: Option<u16>,
) -> Result<(String, u16, ConnectAddr), String> {
    let url = Url::parse(&format!("http://{authority}/"))
        .map_err(|e| format!("invalid authority `{authority}`: {e}"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!(
            "authority `{authority}` must not contain credentials"
        ));
    }
    // The URL parser drops a port equal to the scheme's default, so an
    // explicit `:80` (as in `CONNECT host:80`) has to be noticed here.
    let explicit_default = authority.rsplit_once(':').is_some_and(|(host, port)| {
        !port.is_empty()
            && port.bytes().all(|b| b.is_ascii_digit())
            && (!host.starts_with('[') || host.ends_with(']'))
    });
    let port = url
        .port()
        .or(explicit_default.then_some(80))
        .or(default_port)
        .ok_or_else(|| format!("authority `{authority}` has no port"))?;
    let addr = match url.host() {
        Some(Host::Domain(d)) => ConnectAddr::Name(d.to_string(), port),
        Some(Host::Ipv4(ip)) => ConnectAddr::Ip(SocketAddr::from((ip, port))),
        Some(Host::Ipv6(ip)) => ConnectAddr::Ip(SocketAddr::from((ip, port))),
        None => return Err(format!("authority `{authority}` has no host")),
    };
    let host = url.host_str().unwrap_or_default().to_string();
    Ok((host, port, addr))
}

/// Replaces the request target in the first line of `head`, keeping the
/// method, version token, line ending and all headers exactly as sent.
pub(crate) fn rewrite_target(head: &[u8], new_target: &str) -> Vec<u8> {
    let line_end = head.iter().position(|&b| b == b'\n').unwrap_or(head.len());
    let line = &head[..line_end];
    let first_space = line.iter().position(|&b| b == b' ');
    let last_space = line.iter().rposition(|&b| b == b' ');
    match (first_space, last_space) {
        (Some(first), Some(last)) if first < last => {
            let mut out = Vec::with_capacity(head.len());
            out.extend_from_slice(&head[..=first]);
            out.extend_from_slice(new_target.as_bytes());
            out.extend_from_slice(&head[last..]);
            out
        }
        _ => head.to_vec(),
    }
}

/// Splits an absolute `http://` or `https://` URL into its authority and
/// origin-form target, taking the target byte for byte (no normalization)
/// and dropping any fragment. Returns `None` for other inputs.
pub(crate) fn split_absolute(target: &str) -> Option<(bool, &str, String)> {
    let (https, rest) = if target.len() >= 8 && target[..8].eq_ignore_ascii_case("https://") {
        (true, &target[8..])
    } else if target.len() >= 7 && target[..7].eq_ignore_ascii_case("http://") {
        (false, &target[7..])
    } else {
        return None;
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    let tail = tail.split('#').next().unwrap_or_default();
    let origin_form = match tail.chars().next() {
        None => "/".to_string(),
        Some('?') => format!("/{tail}"),
        Some(_) => tail.to_string(),
    };
    Some((https, authority, origin_form))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrite_keeps_everything_but_the_target() {
        let head = b"GET http://a.test/x HTTP/1.1\r\nHost: a.test\r\n\r\n";
        assert_eq!(
            rewrite_target(head, "/x"),
            b"GET /x HTTP/1.1\r\nHost: a.test\r\n\r\n"
        );
        let lf = b"POST http://a.test/ HTTP/1.0\nX: y\n\n";
        assert_eq!(rewrite_target(lf, "/"), b"POST / HTTP/1.0\nX: y\n\n");
    }

    #[test]
    fn connect_authority_needs_a_port() {
        assert!(parse_authority("a.test:443", None).is_ok());
        assert!(parse_authority("a.test", None).is_err());
        assert!(parse_authority("[::1]:8443", None).is_ok());
        assert!(parse_authority("user@a.test:80", None).is_err());
        // An explicit default port survives the URL parser dropping it.
        assert_eq!(parse_authority("a.test:80", None).expect("port").1, 80);
        assert_eq!(parse_authority("[::1]:80", None).expect("port").1, 80);
        assert!(parse_authority("[::1]", None).is_err());
        assert!(parse_authority("a.test:", None).is_err());
    }

    #[test]
    fn absolute_urls_split_verbatim() {
        assert_eq!(
            split_absolute("HTTPS://Shop.test:8443/a/../b%2f?q=1#frag"),
            Some((true, "Shop.test:8443", "/a/../b%2f?q=1".to_string()))
        );
        assert_eq!(
            split_absolute("http://a.test?x"),
            Some((false, "a.test", "/?x".to_string()))
        );
        assert_eq!(split_absolute("/relative"), None);
        assert_eq!(split_absolute("ftp://a.test/"), None);
    }
}
