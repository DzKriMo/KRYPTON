//! Outbound HTTP/1.x client for requests KRYPTON sends itself, such as
//! Repeater. It shares connection and framing code with the proxy and
//! sends request bytes exactly as given.
//!
//! Sending is split in two so callers can check scope against the real
//! destination before anything leaves the machine: [`prepare`] works out
//! where a request goes, [`Prepared::send`] sends it.

use std::sync::Arc;
use std::time::{Duration, Instant};

use krypton_http_model::{find_head_end, parse_request_head, parse_response_head};
use krypton_tls::rustls::ClientConfig;
use krypton_tls::rustls::pki_types::ServerName;
use thiserror::Error;
use time::OffsetDateTime;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::Barrier;

use crate::capture::{Capture, CapturedMessage};
use crate::io::{read_head, relay_body};
use crate::origin::{Origin, parse_authority, rewrite_target, split_absolute};
use crate::upstream::UpstreamProxy;

pub use crate::h2race::send_together_h2;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PrepareError {
    #[error("target must be an http:// or https:// URL with no path, got `{0}`")]
    BadTarget(String),
    #[error("{0}")]
    BadAuthority(String),
    #[error("the request has no blank line ending its head")]
    NoHeadEnd,
    #[error("the request head is not valid HTTP/1.x: {0}")]
    BadHead(String),
    #[error("CONNECT cannot be sent this way")]
    Connect,
    #[error("server name `{0}` is not valid for TLS")]
    BadServerName(String),
}

#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub connect_timeout: Duration,
    pub idle_timeout: Duration,
    pub max_head_bytes: usize,
    pub max_capture_bytes: usize,
    /// TLS settings for https targets, normally verifying against the
    /// Mozilla roots.
    pub tls: Arc<ClientConfig>,
    /// Another proxy to send through, if any.
    pub upstream: Option<UpstreamProxy>,
}

impl ClientOptions {
    pub fn new(tls: Arc<ClientConfig>) -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(30),
            max_head_bytes: 64 * 1024,
            max_capture_bytes: 10 * 1024 * 1024,
            tls,
            upstream: None,
        }
    }
}

/// A request that is ready to send. Nothing has touched the network yet.
pub struct Prepared {
    pub(crate) origin: Origin,
    url: String,
    method: String,
    protocol: &'static str,
    pub(crate) bytes: Vec<u8>,
}

/// The outcome of sending one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    pub started_at: OffsetDateTime,
    pub duration: Duration,
    pub request: CapturedMessage,
    pub response: Option<CapturedMessage>,
    pub status: Option<u16>,
    /// Set when the exchange did not complete normally.
    pub error: Option<String>,
    /// The version the request went out as, such as `HTTP/1.1`.
    pub protocol: &'static str,
}

/// Whether an error from [`Prepared::send`] happened while connecting, so
/// nothing reached the server and sending again cannot repeat an effect.
pub fn is_connect_failure(error: &str) -> bool {
    error.starts_with("could not connect to ") || error.starts_with("timed out connecting to ")
}

/// Works out where `request` goes when sent to `target`
/// (`scheme://host[:port]`).
///
/// The request is sent byte for byte, with one exception: if its request
/// line holds an absolute URL (as in a request captured by the proxy), the
/// line is rewritten to origin form, since servers expect that. The URL's
/// own host is ignored; `target` decides where the request goes.
pub fn prepare(
    target: &str,
    request: &[u8],
    tls: Arc<ClientConfig>,
) -> Result<Prepared, PrepareError> {
    let (https, authority, path) =
        split_absolute(target.trim()).ok_or_else(|| PrepareError::BadTarget(target.to_string()))?;
    if path != "/" {
        return Err(PrepareError::BadTarget(target.to_string()));
    }
    let default_port = if https { 443 } else { 80 };
    let (host, port, addr) =
        parse_authority(authority, Some(default_port)).map_err(PrepareError::BadAuthority)?;

    let head_len = find_head_end(request).ok_or(PrepareError::NoHeadEnd)?;
    let head = parse_request_head(&request[..head_len])
        .map_err(|e| PrepareError::BadHead(e.to_string()))?
        .ok_or(PrepareError::NoHeadEnd)?;
    if head.method.eq_ignore_ascii_case("CONNECT") {
        return Err(PrepareError::Connect);
    }

    let (bytes, request_target) = match split_absolute(&head.target) {
        Some((_, _, origin_form)) => {
            let mut bytes = rewrite_target(&request[..head_len], &origin_form);
            bytes.extend_from_slice(&request[head_len..]);
            (bytes, origin_form)
        }
        None => (request.to_vec(), head.target.clone()),
    };

    let scheme = if https { "https" } else { "http" };
    let port_text = if port == default_port {
        String::new()
    } else {
        format!(":{port}")
    };
    let path = if request_target == "*" {
        "/"
    } else {
        &request_target
    };
    let url = format!("{scheme}://{host}{port_text}{path}");

    let tls = if https {
        let name = host.trim_matches(['[', ']']).to_string();
        let server_name =
            ServerName::try_from(name.clone()).map_err(|_| PrepareError::BadServerName(name))?;
        Some((server_name, tls))
    } else {
        None
    };

    Ok(Prepared {
        origin: Origin {
            host,
            port,
            addr,
            tls,
        },
        url,
        method: head.method,
        protocol: head.version.as_str(),
        bytes,
    })
}

impl Prepared {
    /// The full URL the request goes to. Check this against scope.
    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn host(&self) -> &str {
        &self.origin.host
    }

    pub fn port(&self) -> u16 {
        self.origin.port
    }

    pub fn method(&self) -> &str {
        &self.method
    }

    /// HTTP version token from the request line, for example `HTTP/1.1`.
    pub fn protocol(&self) -> &str {
        self.protocol
    }

    /// The bytes that will be written to the server.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Sends the request and reads one response. Failures are reported in
    /// [`Sent::error`] so they can be recorded like any other exchange.
    pub async fn send(&self, options: &ClientOptions) -> Sent {
        let started_at = OffsetDateTime::now_utc();
        let clock = Instant::now();
        let mut request = Capture::new(options.max_capture_bytes);
        request.push(&self.bytes);
        let mut response = Capture::new(options.max_capture_bytes);

        let (status, error) = match self.exchange(options, &mut response).await {
            Ok(status) => (Some(status), None),
            Err((status, message)) => (status, Some(message)),
        };
        Sent {
            started_at,
            duration: clock.elapsed(),
            request: request.finish(),
            response: (!response.is_empty()).then(|| response.finish()),
            status,
            error,
            protocol: self.protocol,
        }
    }

    async fn exchange(
        &self,
        options: &ClientOptions,
        response: &mut Capture,
    ) -> Result<u16, (Option<u16>, String)> {
        let stream = self
            .origin
            .connect(options.connect_timeout, options.upstream.as_ref())
            .await
            .map_err(|e| (None, e.message))?;
        let mut upstream = BufReader::new(stream);
        upstream
            .get_mut()
            .write_all(&self.bytes)
            .await
            .map_err(send_failed)?;
        upstream.get_mut().flush().await.map_err(send_failed)?;
        self.read_response(&mut upstream, options, response).await
    }

    /// Like [`Prepared::send`], but writes all of the request except its
    /// last byte, waits at `barrier`, and only then writes that byte. With
    /// every copy waiting at the same barrier, the requests complete at the
    /// server as close together as the network allows. Every call reaches
    /// the barrier once, even when it fails, so the others are not held.
    async fn send_synced(&self, options: &ClientOptions, barrier: &Barrier) -> Sent {
        let mut request = Capture::new(options.max_capture_bytes);
        request.push(&self.bytes);
        let mut response = Capture::new(options.max_capture_bytes);
        let (split, last) = self.bytes.split_at(self.bytes.len().saturating_sub(1));
        let ready = async {
            let stream = self
                .origin
                .connect(options.connect_timeout, options.upstream.as_ref())
                .await
                .map_err(|e| (None, e.message))?;
            let mut upstream = BufReader::new(stream);
            upstream
                .get_mut()
                .write_all(split)
                .await
                .map_err(send_failed)?;
            upstream.get_mut().flush().await.map_err(send_failed)?;
            Ok::<_, (Option<u16>, String)>(upstream)
        }
        .await;
        barrier.wait().await;
        let started_at = OffsetDateTime::now_utc();
        let clock = Instant::now();
        let outcome = match ready {
            Ok(mut upstream) => {
                let written = async {
                    upstream.get_mut().write_all(last).await?;
                    upstream.get_mut().flush().await
                }
                .await;
                match written {
                    Ok(()) => {
                        self.read_response(&mut upstream, options, &mut response)
                            .await
                    }
                    Err(e) => Err(send_failed(e)),
                }
            }
            Err(e) => Err(e),
        };
        let (status, error) = match outcome {
            Ok(status) => (Some(status), None),
            Err((status, message)) => (status, Some(message)),
        };
        Sent {
            started_at,
            duration: clock.elapsed(),
            request: request.finish(),
            response: (!response.is_empty()).then(|| response.finish()),
            status,
            error,
            protocol: self.protocol,
        }
    }

    async fn read_response<S>(
        &self,
        upstream: &mut BufReader<S>,
        options: &ClientOptions,
        response: &mut Capture,
    ) -> Result<u16, (Option<u16>, String)>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        loop {
            let head = read_head(upstream, options.max_head_bytes, options.idle_timeout)
                .await
                .map_err(|e| (None, format!("bad response: {e}")))?
                .ok_or((
                    None,
                    "the server closed the connection without responding".into(),
                ))?;
            let parsed = parse_response_head(&head)
                .map_err(|e| (None, format!("bad response: {e}")))?
                .ok_or((None, "incomplete response head".into()))?;
            response.push(&head);
            let status = parsed.status;
            if parsed.is_informational() && status != 101 {
                continue;
            }
            if status == 101 {
                return Ok(status);
            }
            let framing = parsed
                .framing(&self.method)
                .map_err(|e| (Some(status), format!("bad response framing: {e}")))?;
            relay_body(
                upstream,
                &mut tokio::io::sink(),
                framing,
                response,
                options.idle_timeout,
            )
            .await
            .map_err(|e| {
                (
                    Some(status),
                    format!("reading the response body failed: {e}"),
                )
            })?;
            return Ok(status);
        }
    }
}

fn send_failed(e: std::io::Error) -> (Option<u16>, String) {
    (None, format!("sending the request failed: {e}"))
}

/// Sends every request at once for testing race conditions: each is
/// written but for its last byte on a connection of its own, and the last
/// bytes go out together. Results are in the order given.
pub async fn send_together(requests: &[Prepared], options: &ClientOptions) -> Vec<Sent> {
    let barrier = Barrier::new(requests.len());
    futures_util::future::join_all(
        requests
            .iter()
            .map(|request| request.send_synced(options, &barrier)),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tls() -> Arc<ClientConfig> {
        krypton_tls::client_config().expect("tls config")
    }

    #[test]
    fn prepare_builds_urls_and_keeps_bytes() {
        let raw = b"GET /a/../b%2f?q=1 HTTP/1.1\r\nHost: shop.test\r\n\r\n";
        let p = prepare("https://shop.test", raw, tls()).expect("prepare");
        assert_eq!(p.url(), "https://shop.test/a/../b%2f?q=1");
        assert_eq!(p.bytes(), raw);
        assert_eq!(p.port(), 443);
        assert_eq!(p.method(), "GET");

        let p = prepare("http://127.0.0.1:8080/", raw, tls()).expect("prepare");
        assert_eq!(p.url(), "http://127.0.0.1:8080/a/../b%2f?q=1");
    }

    #[test]
    fn absolute_request_lines_become_origin_form() {
        let raw =
            b"POST http://old.test/x?y HTTP/1.1\r\nHost: old.test\r\nContent-Length: 2\r\n\r\nhi";
        let p = prepare("http://new.test:81", raw, tls()).expect("prepare");
        assert_eq!(p.url(), "http://new.test:81/x?y");
        assert_eq!(
            p.bytes(),
            b"POST /x?y HTTP/1.1\r\nHost: old.test\r\nContent-Length: 2\r\n\r\nhi"
        );
    }

    #[test]
    fn bad_input_is_refused_before_sending() {
        let ok = b"GET / HTTP/1.1\r\n\r\n";
        assert!(matches!(
            prepare("shop.test", ok, tls()),
            Err(PrepareError::BadTarget(_))
        ));
        assert!(matches!(
            prepare("https://shop.test/path", ok, tls()),
            Err(PrepareError::BadTarget(_))
        ));
        assert!(matches!(
            prepare("ftp://shop.test", ok, tls()),
            Err(PrepareError::BadTarget(_))
        ));
        assert_eq!(
            prepare("http://shop.test", b"GET / HTTP/1.1\r\n", tls()).err(),
            Some(PrepareError::NoHeadEnd)
        );
        assert_eq!(
            prepare("http://shop.test", b"CONNECT a:1 HTTP/1.1\r\n\r\n", tls()).err(),
            Some(PrepareError::Connect)
        );
        assert!(matches!(
            prepare("http://shop.test", b"NOT HTTP\r\n\r\n", tls()),
            Err(PrepareError::BadHead(_))
        ));
    }
}
