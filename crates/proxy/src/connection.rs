//! One client connection: read requests, forward them, record them.
//!
//! The same request loop runs on plain client connections and inside
//! intercepted TLS tunnels. The only difference is how a request target is
//! turned into an upstream server, which [`Mode`] decides.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use krypton_http_model::{Framing, RequestHead, parse_request_head, parse_response_head};
use krypton_tls::rustls::ClientConfig;
use krypton_tls::rustls::pki_types::ServerName;
use time::OffsetDateTime;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::debug;
use url::{Host, Url};

use crate::capture::{Capture, CapturedExchange};
use crate::io::{read_head, relay_body, send_error, timed};
use crate::stream::{BoxStream, Prefixed};
use crate::{Context, Intercept};

type Conn = BufReader<BoxStream>;

const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

/// How request targets on a client connection are resolved.
enum Mode {
    /// Ordinary proxy use: requests carry absolute `http://` URLs.
    Proxy,
    /// Inside an intercepted CONNECT tunnel: requests carry origin-form
    /// targets for one fixed HTTPS server.
    Intercepted(Arc<Origin>),
}

pub async fn serve(stream: TcpStream, context: Arc<Context>) {
    session(BufReader::new(Box::new(stream)), Mode::Proxy, &context).await;
}

async fn session(mut client: Conn, mode: Mode, context: &Context) {
    let config = &context.config;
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
            match mode {
                Mode::Proxy => tunnel(client, head, head_bytes, context).await,
                Mode::Intercepted(_) => {
                    let message = "CONNECT is not allowed inside an intercepted tunnel";
                    let _ = send_error(client.get_mut(), 400, message).await;
                }
            }
            return;
        }

        let destination = match &mode {
            Mode::Proxy => Destination::from_absolute(&head.target),
            Mode::Intercepted(origin) => Destination::within(origin, &head.target),
        };
        let destination = match destination {
            Ok(d) => d,
            Err(message) => {
                // Not something the proxy can forward, so nothing to record.
                let _ = send_error(client.get_mut(), 400, &message).await;
                return;
            }
        };
        if !forward(&mut client, head, head_bytes, destination, context).await {
            return;
        }
    }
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

/// An upstream server and how to reach it.
struct Origin {
    /// Host as it appears in URLs; IPv6 addresses keep their brackets.
    host: String,
    port: u16,
    addr: ConnectAddr,
    /// Set for HTTPS origins: the name to verify and the client settings.
    tls: Option<(ServerName<'static>, Arc<ClientConfig>)>,
}

impl Origin {
    async fn connect(&self, context: &Context) -> Result<BoxStream, Failure> {
        let config = &context.config;
        let (host, port) = (&self.host, self.port);
        let tcp = match timed(config.connect_timeout, self.addr.connect()).await {
            Ok(tcp) => tcp,
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                return Err(Failure::reply(
                    504,
                    format!("timed out connecting to {host}:{port}"),
                ));
            }
            Err(e) => {
                return Err(Failure::reply(
                    502,
                    format!("could not connect to {host}:{port}: {e}"),
                ));
            }
        };
        let Some((name, tls_config)) = &self.tls else {
            return Ok(Box::new(tcp));
        };
        let connector = TlsConnector::from(Arc::clone(tls_config));
        let tls = timed(config.connect_timeout, connector.connect(name.clone(), tcp))
            .await
            .map_err(|e| {
                Failure::reply(502, format!("TLS handshake with {host}:{port} failed: {e}"))
            })?;
        Ok(Box::new(tls))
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

/// Where one request goes.
struct Destination {
    origin: Arc<Origin>,
    /// The request target to send upstream, taken byte for byte from the
    /// client (no normalization).
    origin_form: String,
    /// The full URL, as recorded in history.
    url: String,
}

impl Destination {
    /// For ordinary proxy requests in absolute form.
    fn from_absolute(target: &str) -> Result<Self, String> {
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
            origin: Arc::new(Origin {
                host,
                port,
                addr,
                tls: None,
            }),
            origin_form,
            url: target.to_string(),
        })
    }

    /// For requests inside an intercepted tunnel to `origin`.
    fn within(origin: &Arc<Origin>, target: &str) -> Result<Self, String> {
        if !(target.starts_with('/') || target == "*") {
            return Err(format!(
                "expected an origin-form request target inside the tunnel, got `{target}`"
            ));
        }
        let port = if origin.port == 443 {
            String::new()
        } else {
            format!(":{}", origin.port)
        };
        let path = if target == "*" { "" } else { target };
        Ok(Self {
            origin: Arc::clone(origin),
            origin_form: target.to_string(),
            url: format!("https://{}{port}{path}", origin.host),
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
    Upgraded { upstream: Conn },
}

/// Forwards one request. Returns whether to keep reading requests from
/// this client.
async fn forward(
    client: &mut Conn,
    head: RequestHead,
    head_bytes: Vec<u8>,
    destination: Destination,
    context: &Context,
) -> bool {
    let started_at = OffsetDateTime::now_utc();
    let clock = Instant::now();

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
        Ok(Done::Complete { keep_alive }) => (keep_alive, None, None),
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
            target: destination.url,
            host: destination.origin.host.clone(),
            port: destination.origin.port,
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
    client: &mut Conn,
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

    let mut upstream = BufReader::new(destination.origin.connect(context).await?);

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

/// Handles CONNECT: intercepts the tunnel if interception is configured
/// and the policy allows it for this host, otherwise opens a blind tunnel.
async fn tunnel(mut client: Conn, head: RequestHead, head_bytes: Vec<u8>, context: &Context) {
    let (host, port, addr) = match parse_authority(&head.target, None) {
        Ok(parts) => parts,
        Err(message) => {
            let _ = send_error(client.get_mut(), 400, &message).await;
            return;
        }
    };
    let tunnel = Tunnel {
        started_at: OffsetDateTime::now_utc(),
        clock: Instant::now(),
        head,
        head_bytes,
        host,
        port,
    };

    match context
        .intercept
        .as_ref()
        .filter(|i| i.policy.should_intercept(&tunnel.host, tunnel.port))
    {
        Some(intercept) => intercept_tunnel(client, tunnel, addr, intercept, context).await,
        None => blind_tunnel(client, tunnel, addr, context).await,
    }
}

/// A CONNECT request being handled.
struct Tunnel {
    started_at: OffsetDateTime,
    clock: Instant,
    head: RequestHead,
    head_bytes: Vec<u8>,
    host: String,
    port: u16,
}

impl Tunnel {
    async fn record(&self, context: &Context, status: Option<u16>, error: Option<String>) {
        let mut request = Capture::new(context.config.max_capture_bytes);
        request.push(&self.head_bytes);
        record(
            context,
            CapturedExchange {
                started_at: self.started_at,
                duration: self.clock.elapsed(),
                method: self.head.method.clone(),
                target: self.head.target.clone(),
                host: self.host.clone(),
                port: self.port,
                protocol: self.head.version.as_str().to_string(),
                request: request.finish(),
                response: None,
                status,
                error,
                tunnel: true,
            },
        )
        .await;
    }
}

async fn blind_tunnel(mut client: Conn, tunnel: Tunnel, addr: ConnectAddr, context: &Context) {
    let (host, port) = (&tunnel.host, tunnel.port);
    let connected = match timed(context.config.connect_timeout, addr.connect()).await {
        Ok(stream) => Ok(stream),
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
            Err((504, format!("timed out connecting to {host}:{port}")))
        }
        Err(e) => Err((502, format!("could not connect to {host}:{port}: {e}"))),
    };

    let (upstream, status, error) = match connected {
        Ok(stream) => match client.get_mut().write_all(ESTABLISHED).await {
            Ok(()) => (Some(stream), Some(200), None),
            Err(e) => (None, None, Some(format!("client went away: {e}"))),
        },
        Err((code, message)) => {
            let _ = send_error(client.get_mut(), code, &message).await;
            (None, Some(code), Some(message))
        }
    };
    tunnel.record(context, status, error).await;

    if let Some(mut upstream) = upstream {
        if let Err(e) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
            debug!("tunnel ended: {e}");
        }
    }
}

/// Terminates the client's TLS with a certificate from the KRYPTON CA and
/// runs the normal request loop inside, forwarding each request over a new
/// verified TLS connection to the real server.
///
/// Individual requests are recorded as they complete. The CONNECT itself
/// is only recorded when interception fails.
async fn intercept_tunnel(
    mut client: Conn,
    tunnel: Tunnel,
    addr: ConnectAddr,
    intercept: &Intercept,
    context: &Context,
) {
    let server_config = match intercept.interceptor.server_config(&tunnel.host) {
        Ok(config) => config,
        Err(e) => {
            let message = format!("could not prepare interception: {e}");
            let _ = send_error(client.get_mut(), 502, &message).await;
            tunnel.record(context, Some(502), Some(message)).await;
            return;
        }
    };
    if let Err(e) = client.get_mut().write_all(ESTABLISHED).await {
        debug!("client went away before the tunnel opened: {e}");
        return;
    }

    let buffered = client.buffer().to_vec();
    let raw = Prefixed::new(buffered, client.into_inner());
    let acceptor = TlsAcceptor::from(server_config);
    let tls = match timed(context.config.idle_timeout, acceptor.accept(raw)).await {
        Ok(tls) => tls,
        Err(e) => {
            let message = format!(
                "client TLS handshake failed: {e} (the client may not trust the KRYPTON CA)"
            );
            tunnel.record(context, Some(200), Some(message)).await;
            return;
        }
    };

    // Verify the upstream server under the name the client asked for, or
    // the CONNECT host when the client sent no SNI.
    let sni = tls.get_ref().1.server_name().map(str::to_string);
    let name = sni.unwrap_or_else(|| tunnel.host.trim_matches(['[', ']']).to_string());
    let server_name = match ServerName::try_from(name) {
        Ok(name) => name,
        Err(e) => {
            let message = format!("invalid server name: {e}");
            tunnel.record(context, Some(200), Some(message)).await;
            return;
        }
    };

    let origin = Arc::new(Origin {
        host: tunnel.host,
        port: tunnel.port,
        addr,
        tls: Some((server_name, intercept.interceptor.upstream_config())),
    });
    let client: Conn = BufReader::new(Box::new(tls));
    Box::pin(session(client, Mode::Intercepted(origin), context)).await;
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
        let d = Destination::from_absolute("http://Example.com:8080/a/../b%2f?q=1#frag")
            .expect("valid");
        assert_eq!(d.origin_form, "/a/../b%2f?q=1");
        assert_eq!(d.origin.host, "example.com");
        assert_eq!(d.origin.port, 8080);
        assert_eq!(d.url, "http://Example.com:8080/a/../b%2f?q=1#frag");

        let origin_form = |t: &str| Destination::from_absolute(t).expect("valid").origin_form;
        assert_eq!(origin_form("http://a.test"), "/");
        assert_eq!(origin_form("HTTP://a.test?x"), "/?x");
        assert_eq!(
            Destination::from_absolute("http://[::1]/")
                .expect("valid")
                .origin
                .host,
            "[::1]"
        );
    }

    #[test]
    fn non_proxy_targets_are_rejected() {
        assert!(Destination::from_absolute("/just/a/path").is_err());
        assert!(Destination::from_absolute("https://a.test/").is_err());
        assert!(Destination::from_absolute("http://user:pw@a.test/").is_err());
        assert!(Destination::from_absolute("http:///nohost").is_err());
    }

    #[test]
    fn intercepted_targets_build_https_urls() {
        let (host, port, addr) = parse_authority("shop.test:443", None).expect("authority");
        let origin = Arc::new(Origin {
            host,
            port,
            addr,
            tls: None,
        });
        let d = Destination::within(&origin, "/cart?x=1").expect("valid");
        assert_eq!(d.url, "https://shop.test/cart?x=1");
        assert_eq!(d.origin_form, "/cart?x=1");
        assert!(Destination::within(&origin, "http://other.test/").is_err());

        let (host, port, addr) = parse_authority("shop.test:8443", None).expect("authority");
        let origin = Arc::new(Origin {
            host,
            port,
            addr,
            tls: None,
        });
        assert_eq!(
            Destination::within(&origin, "/").expect("valid").url,
            "https://shop.test:8443/"
        );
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
