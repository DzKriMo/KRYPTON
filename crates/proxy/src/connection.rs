//! One client connection: read requests, forward them, record them.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use krypton_http_model::{Framing, RequestHead, parse_request_head, parse_response_head};
use time::OffsetDateTime;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tracing::debug;
use url::{Host, Url};

use crate::Context;
use crate::capture::{Capture, CapturedExchange};
use crate::io::{read_head, relay_body, send_error, timed};

type Client = BufReader<TcpStream>;
type Upstream = BufReader<TcpStream>;

pub async fn serve(stream: TcpStream, context: Arc<Context>) {
    let config = &context.config;
    let mut client = BufReader::new(stream);
    loop {
        let head_bytes =
            match read_head(&mut client, config.max_head_bytes, config.idle_timeout).await {
                Ok(Some(bytes)) => bytes,
                Ok(None) => return,
                Err(e) => {
                    debug!("bad request head: {e}");
                    let _ = send_error(client.get_mut(), 400, &e.to_string()).await;
                    return;
                }
            };
        let head = match parse_request_head(&head_bytes) {
            Ok(Some(head)) => head,
            Ok(None) => return,
            Err(e) => {
                let _ = send_error(client.get_mut(), 400, &e.to_string()).await;
                return;
            }
        };

        if head.method.eq_ignore_ascii_case("CONNECT") {
            tunnel(client, head, head_bytes, &context).await;
            return;
        }
        if !forward(&mut client, head, head_bytes, &context).await {
            return;
        }
    }
}

/// Where an absolute-form request should go, and what to send there.
struct Destination {
    host: String,
    port: u16,
    addr: ConnectAddr,
    /// The request target rewritten to origin form, taken byte for byte
    /// from the client's target (no normalization).
    origin_form: String,
}

enum ConnectAddr {
    Name(String, u16),
    Ip(SocketAddr),
}

impl ConnectAddr {
    async fn connect(&self) -> std::io::Result<TcpStream> {
        match self {
            ConnectAddr::Name(name, port) => TcpStream::connect((name.as_str(), *port)).await,
            ConnectAddr::Ip(addr) => TcpStream::connect(addr).await,
        }
    }
}

/// Parses `host[:port]`, using the URL parser so hosts are handled the same
/// way as everywhere else in KRYPTON.
fn parse_authority(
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
    let port = url
        .port()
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

impl Destination {
    fn from_target(target: &str) -> Result<Self, String> {
        let rest = target
            .get(..7)
            .filter(|scheme| scheme.eq_ignore_ascii_case("http://"))
            .map(|_| &target[7..])
            .ok_or_else(|| {
                "expected an absolute http:// URL; configure KRYPTON as an HTTP proxy \
                 (HTTPS goes through CONNECT)"
                    .to_string()
            })?;
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(authority_end);
        let tail = tail.split('#').next().unwrap_or_default();
        let origin_form = match tail.chars().next() {
            None => "/".to_string(),
            Some('?') => format!("/{tail}"),
            Some(_) => tail.to_string(),
        };
        let (host, port, addr) = parse_authority(authority, Some(80))?;
        Ok(Self {
            host,
            port,
            addr,
            origin_form,
        })
    }
}

/// Replaces the request target in the first line of `head`, keeping the
/// method, version token, line ending and all headers exactly as sent.
fn rewrite_target(head: &[u8], new_target: &str) -> Vec<u8> {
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

struct Failure {
    /// Status to send the client, or `None` if a response has already
    /// started and the only option is to close the connection.
    reply: Option<u16>,
    message: String,
}

impl Failure {
    fn reply(status: u16, message: impl Into<String>) -> Self {
        Self {
            reply: Some(status),
            message: message.into(),
        }
    }

    fn closed(message: impl Into<String>) -> Self {
        Self {
            reply: None,
            message: message.into(),
        }
    }
}

enum Done {
    /// Finished; `keep_alive` says whether the client connection can carry
    /// another request.
    Complete { keep_alive: bool },
    /// The origin switched protocols. Both sides should now be spliced.
    Upgraded { upstream: Upstream },
}

/// Forwards one plain HTTP request. Returns whether to keep reading
/// requests from this client.
async fn forward(
    client: &mut Client,
    head: RequestHead,
    head_bytes: Vec<u8>,
    context: &Context,
) -> bool {
    let started_at = OffsetDateTime::now_utc();
    let clock = Instant::now();

    let destination = match Destination::from_target(&head.target) {
        Ok(d) => d,
        Err(message) => {
            // Not proxy traffic, so nothing to record.
            let _ = send_error(client.get_mut(), 400, &message).await;
            return false;
        }
    };

    let mut recording = Recording::new(context.config.max_capture_bytes);
    recording.request.push(&head_bytes);
    let outcome = exchange(
        client,
        &head,
        &head_bytes,
        &destination,
        &mut recording,
        context,
    )
    .await;
    let Recording {
        request,
        response,
        status,
    } = recording;

    let (keep_alive, upgraded, error) = match outcome {
        Ok(Done::Complete { keep_alive, .. }) => (keep_alive, None, None),
        Ok(Done::Upgraded { upstream }) => (false, Some(upstream), None),
        Err(failure) => {
            if let Some(code) = failure.reply {
                let _ = send_error(client.get_mut(), code, &failure.message).await;
            }
            (false, None, Some(failure.message))
        }
    };

    record(
        context,
        CapturedExchange {
            started_at,
            duration: clock.elapsed(),
            method: head.method.clone(),
            target: head.target.clone(),
            host: destination.host.clone(),
            port: destination.port,
            protocol: head.version.as_str().to_string(),
            request: request.finish(),
            response: (!response.is_empty()).then(|| response.finish()),
            status,
            error,
            tunnel: false,
        },
    )
    .await;

    if let Some(mut upstream) = upgraded {
        if let Err(e) = tokio::io::copy_bidirectional(client, &mut upstream).await {
            debug!("upgraded connection ended: {e}");
        }
    }
    keep_alive
}

/// What has been seen of one exchange so far.
struct Recording {
    request: Capture,
    response: Capture,
    status: Option<u16>,
}

impl Recording {
    fn new(limit: usize) -> Self {
        Self {
            request: Capture::new(limit),
            response: Capture::new(limit),
            status: None,
        }
    }
}

async fn exchange(
    client: &mut Client,
    head: &RequestHead,
    head_bytes: &[u8],
    destination: &Destination,
    recording: &mut Recording,
    context: &Context,
) -> Result<Done, Failure> {
    let config = &context.config;
    let request_framing = head
        .framing()
        .map_err(|e| Failure::reply(400, e.to_string()))?;

    let stream = tokio::time::timeout(config.connect_timeout, destination.addr.connect())
        .await
        .map_err(|_| {
            Failure::reply(
                504,
                format!(
                    "timed out connecting to {}:{}",
                    destination.host, destination.port
                ),
            )
        })?
        .map_err(|e| {
            Failure::reply(
                502,
                format!(
                    "could not connect to {}:{}: {e}",
                    destination.host, destination.port
                ),
            )
        })?;
    let mut upstream = BufReader::new(stream);

    let upstream_error =
        |e: std::io::Error| Failure::reply(502, format!("forwarding request failed: {e}"));
    upstream
        .get_mut()
        .write_all(&rewrite_target(head_bytes, &destination.origin_form))
        .await
        .map_err(upstream_error)?;
    relay_body(
        client,
        upstream.get_mut(),
        request_framing,
        &mut recording.request,
        config.idle_timeout,
    )
    .await
    .map_err(upstream_error)?;
    upstream.get_mut().flush().await.map_err(upstream_error)?;

    loop {
        let response_head = read_head(&mut upstream, config.max_head_bytes, config.idle_timeout)
            .await
            .map_err(|e| Failure::reply(502, format!("bad response from upstream: {e}")))?
            .ok_or_else(|| {
                Failure::reply(502, "upstream closed the connection without responding")
            })?;
        let parsed = parse_response_head(&response_head)
            .map_err(|e| Failure::reply(502, format!("bad response from upstream: {e}")))?
            .ok_or_else(|| Failure::reply(502, "incomplete response head from upstream"))?;

        recording.response.push(&response_head);
        recording.status = Some(parsed.status);
        let client_gone =
            |e: std::io::Error| Failure::closed(format!("relaying response failed: {e}"));
        client
            .get_mut()
            .write_all(&response_head)
            .await
            .map_err(client_gone)?;

        if parsed.status == 101 {
            client.get_mut().flush().await.map_err(client_gone)?;
            return Ok(Done::Upgraded { upstream });
        }
        if parsed.is_informational() {
            continue;
        }

        let framing = parsed
            .framing(&head.method)
            .map_err(|e| Failure::closed(format!("bad response framing: {e}")))?;
        relay_body(
            &mut upstream,
            client.get_mut(),
            framing,
            &mut recording.response,
            config.idle_timeout,
        )
        .await
        .map_err(client_gone)?;
        client.get_mut().flush().await.map_err(client_gone)?;

        return Ok(Done::Complete {
            keep_alive: head.keeps_alive()
                && parsed.keeps_alive()
                && framing != Framing::UntilClose,
        });
    }
}

/// Handles CONNECT by opening a blind tunnel.
async fn tunnel(mut client: Client, head: RequestHead, head_bytes: Vec<u8>, context: &Context) {
    let started_at = OffsetDateTime::now_utc();
    let clock = Instant::now();
    let config = &context.config;

    let (host, port, addr) = match parse_authority(&head.target, None) {
        Ok(parts) => parts,
        Err(message) => {
            let _ = send_error(client.get_mut(), 400, &message).await;
            return;
        }
    };

    let mut request = Capture::new(config.max_capture_bytes);
    request.push(&head_bytes);
    let connected = match timed(config.connect_timeout, addr.connect()).await {
        Ok(stream) => Ok(stream),
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
            Err((504, format!("timed out connecting to {host}:{port}")))
        }
        Err(e) => Err((502, format!("could not connect to {host}:{port}: {e}"))),
    };

    let established = b"HTTP/1.1 200 Connection Established\r\n\r\n";
    let (mut upstream, status, error) = match connected {
        Ok(stream) => match client.get_mut().write_all(established).await {
            Ok(()) => (Some(stream), Some(200), None),
            Err(e) => (None, None, Some(format!("client went away: {e}"))),
        },
        Err((code, message)) => {
            let _ = send_error(client.get_mut(), code, &message).await;
            (None, Some(code), Some(message))
        }
    };

    record(
        context,
        CapturedExchange {
            started_at,
            duration: clock.elapsed(),
            method: head.method.clone(),
            target: head.target.clone(),
            host,
            port,
            protocol: head.version.as_str().to_string(),
            request: request.finish(),
            response: None,
            status,
            error,
            tunnel: true,
        },
    )
    .await;

    if let Some(upstream) = upstream.as_mut() {
        if let Err(e) = tokio::io::copy_bidirectional(&mut client, upstream).await {
            debug!("tunnel ended: {e}");
        }
    }
}

/// Hands an exchange to the sink on a blocking thread and waits for it, so
/// a slow disk slows the client down instead of growing a queue.
async fn record(context: &Context, exchange: CapturedExchange) {
    let sink = Arc::clone(&context.sink);
    if let Err(e) = tokio::task::spawn_blocking(move || sink.record(exchange)).await {
        tracing::error!("capture sink failed: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_form_is_taken_verbatim() {
        let d =
            Destination::from_target("http://Example.com:8080/a/../b%2f?q=1#frag").expect("valid");
        assert_eq!(d.origin_form, "/a/../b%2f?q=1");
        assert_eq!(d.host, "example.com");
        assert_eq!(d.port, 8080);

        assert_eq!(
            Destination::from_target("http://a.test")
                .expect("valid")
                .origin_form,
            "/"
        );
        assert_eq!(
            Destination::from_target("HTTP://a.test?x")
                .expect("valid")
                .origin_form,
            "/?x"
        );
        assert_eq!(
            Destination::from_target("http://[::1]/")
                .expect("valid")
                .host,
            "[::1]"
        );
    }

    #[test]
    fn non_proxy_targets_are_rejected() {
        assert!(Destination::from_target("/just/a/path").is_err());
        assert!(Destination::from_target("https://a.test/").is_err());
        assert!(Destination::from_target("http://user:pw@a.test/").is_err());
        assert!(Destination::from_target("http:///nohost").is_err());
    }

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
    }
}
