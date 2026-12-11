//! One client connection: read requests, forward them, record them.
//!
//! The same request loop runs on plain client connections and inside
//! intercepted TLS tunnels. The only difference is how a request target is
//! turned into an upstream server, which [`Mode`] decides.

use std::sync::Arc;
use std::time::Instant;

use krypton_http_model::{
    Framing, RequestHead, ResponseHead, is_websocket_upgrade, parse_request_head,
    parse_response_head, remove_header,
};
use krypton_tls::rustls::pki_types::ServerName;
use krypton_tls::rustls::server::Acceptor;
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::LazyConfigAcceptor;
use tracing::debug;
use uuid::Uuid;

use crate::capture::{Capture, CapturedExchange};
use crate::hold::{HoldController, MAX_HOLD_BYTES, Released};
use crate::io::{read_head, relay_body, send_error, timed};
use crate::origin::{
    ConnectAddr, Origin, connect_tls, parse_authority, rewrite_target, split_absolute,
};
use crate::rewrite::{
    CappedBuffer, MAX_REWRITE_BYTES, RewriteDirection, Wants, dechunk, rewrite_message, with_length,
};
use crate::stream::{BoxStream, Prefixed};
use crate::{Context, Intercept};
use crate::{auth, h2relay, ws};

type Conn = BufReader<BoxStream>;

/// An upstream connection kept open after a response, for the next request
/// on the same client connection to the same origin.
struct Pooled {
    key: String,
    conn: Conn,
}

fn pool_key(origin: &Origin) -> String {
    format!("{}:{}:{}", origin.host, origin.port, origin.tls.is_some())
}

/// First byte of a TLS handshake record.
const TLS_HANDSHAKE: u8 = 0x16;

const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";

/// How request targets on a client connection are resolved.
enum Mode {
    /// Ordinary proxy use: requests carry absolute `http://` URLs.
    Proxy,
    /// Inside an intercepted CONNECT tunnel: requests carry origin-form
    /// targets for one fixed server, reached over TLS or, when the client
    /// sent plain HTTP into the tunnel, without it.
    Intercepted(Arc<Origin>),
}

pub async fn serve(stream: TcpStream, context: Arc<Context>) {
    session(BufReader::new(Box::new(stream)), Mode::Proxy, &context).await;
}

async fn session(mut client: Conn, mode: Mode, context: &Arc<Context>) {
    let config = &context.config;
    let mut pool: Option<Pooled> = None;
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

        // Requests to the listener itself must carry the listener's
        // credentials when it has them. Requests inside a tunnel were
        // already authorized by its CONNECT.
        let (head, head_bytes) = match (&mode, &config.auth) {
            (Mode::Proxy, Some(credentials)) => {
                if !auth::authorized(&head, credentials) {
                    let _ = auth::send_required(client.get_mut()).await;
                    return;
                }
                // The credentials are for KRYPTON, not for the server, and
                // are not kept in history.
                match remove_header(&head_bytes, "proxy-authorization")
                    .and_then(|stripped| Some((parse_request_head(&stripped).ok()??, stripped)))
                {
                    Some(stripped) => stripped,
                    None => (head, head_bytes),
                }
            }
            _ => (head, head_bytes),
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
        if !forward(
            &mut client,
            head,
            head_bytes,
            destination,
            &mut pool,
            context,
        )
        .await
        {
            return;
        }
    }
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
        let not_proxy = || {
            "expected an absolute http:// URL; configure KRYPTON as an HTTP proxy \
             (HTTPS goes through CONNECT)"
                .to_string()
        };
        let (https, authority, origin_form) = split_absolute(target).ok_or_else(not_proxy)?;
        if https {
            return Err(not_proxy());
        }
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
        let (scheme, default_port) = match origin.tls {
            Some(_) => ("https", 443),
            None => ("http", 80),
        };
        let port = if origin.port == default_port {
            String::new()
        } else {
            format!(":{}", origin.port)
        };
        let path = if target == "*" { "" } else { target };
        Ok(Self {
            origin: Arc::clone(origin),
            origin_form: target.to_string(),
            url: format!("{scheme}://{}{port}{path}", origin.host),
        })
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
    pool: &mut Option<Pooled>,
    context: &Context,
) -> bool {
    let id = Uuid::new_v4();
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
        pool,
        context,
    )
    .await;
    let Recording {
        request,
        original,
        response,
        original_response,
        rewrites,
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

    let url = destination.url.clone();
    record(
        context,
        CapturedExchange {
            id,
            started_at,
            duration: clock.elapsed(),
            method: head.method.clone(),
            target: destination.url,
            host: destination.origin.host.clone(),
            port: destination.origin.port,
            protocol: head.version.as_str().to_string(),
            request: request.finish(),
            original_request: original.map(Capture::finish),
            response: (!response.is_empty()).then(|| response.finish()),
            original_response: original_response.map(Capture::finish),
            rewrites,
            status,
            error,
            tunnel: false,
        },
    )
    .await;

    if let Some(mut upstream) = upgraded {
        if is_websocket_upgrade(&head) {
            ws::relay(client, upstream, id, &url, context).await;
        } else if let Err(e) = tokio::io::copy_bidirectional(client, &mut upstream).await {
            debug!("upgraded connection ended: {e}");
        }
    }
    keep_alive
}

/// The head to send upstream: the request target in origin form and, for
/// WebSocket upgrades, without `Sec-WebSocket-Extensions`, so the server
/// does not compress messages (ADR 0006). The flag says whether anything
/// besides the target changed, in which case the client's original is kept.
fn upstream_head(
    head: &RequestHead,
    head_bytes: &[u8],
    destination: &Destination,
) -> (Vec<u8>, bool) {
    let rewritten = rewrite_target(head_bytes, &destination.origin_form);
    if is_websocket_upgrade(head) {
        if let Some(stripped) = remove_header(&rewritten, "sec-websocket-extensions") {
            return (stripped, true);
        }
    }
    (rewritten, false)
}

/// What has been seen of one exchange so far.
struct Recording {
    /// What was sent upstream.
    request: Capture,
    /// What the client sent, when it was changed before forwarding.
    original: Option<Capture>,
    /// What the client got.
    response: Capture,
    /// What the server sent, when rules changed the response.
    original_response: Option<Capture>,
    rewrites: Vec<String>,
    status: Option<u16>,
}

impl Recording {
    fn new(limit: usize) -> Self {
        Self {
            request: Capture::new(limit),
            original: None,
            response: Capture::new(limit),
            original_response: None,
            rewrites: Vec::new(),
            status: None,
        }
    }
}

/// Reads the rest of a request into memory. Returns the bytes to send
/// upstream (target in origin form) and whether the proxy itself changed
/// anything besides the target.
async fn read_request(
    client: &mut Conn,
    head: &RequestHead,
    head_bytes: &[u8],
    destination: &Destination,
    recording: &mut Recording,
    context: &Context,
) -> Result<(Vec<u8>, bool), Failure> {
    let framing = head
        .framing()
        .map_err(|e| Failure::reply(400, e.to_string()))?;
    let mut body = Vec::new();
    relay_body(
        client,
        &mut body,
        framing,
        &mut recording.request,
        context.config.idle_timeout,
    )
    .await
    .map_err(|e| Failure::reply(400, format!("reading the request body failed: {e}")))?;
    let (mut outgoing, changed_by_proxy) = upstream_head(head, head_bytes, destination);
    outgoing.extend_from_slice(&body);
    Ok((outgoing, changed_by_proxy))
}

/// Holds a request for a person. Returns what to send, or the failure to
/// answer the client with.
async fn hold_request(
    outgoing: Vec<u8>,
    method: &str,
    destination: &Destination,
    holds: &HoldController,
) -> Result<Vec<u8>, Failure> {
    if outgoing.len() > MAX_HOLD_BYTES {
        debug!(
            url = %destination.url,
            "request is too large to hold, forwarding unchanged"
        );
        return Ok(outgoing);
    }
    match holds.hold(method, &destination.url, outgoing).await {
        Released::Forward(bytes) => Ok(bytes),
        Released::Dropped => Err(Failure::reply(403, "the request was dropped in KRYPTON")),
        Released::TimedOut => Err(Failure::reply(
            403,
            "the request was held without a decision for too long, so it was dropped",
        )),
    }
}

/// Reads, rewrites and holds a request as configured. Returns the bytes to
/// send and the method to read the response with, or `None` when the
/// request can be streamed as it arrives.
async fn prepare_request(
    client: &mut Conn,
    head: &RequestHead,
    head_bytes: &[u8],
    destination: &Destination,
    recording: &mut Recording,
    context: &Context,
) -> Result<Option<(Vec<u8>, String)>, Failure> {
    let rewrite = context
        .rewriter
        .as_ref()
        .map(|r| (r, r.wants(RewriteDirection::Request, &destination.url)))
        .filter(|(_, wants)| *wants != Wants::Nothing);
    let holds = context
        .holds
        .as_ref()
        .filter(|h| h.wants(&head.method, &destination.url));
    if rewrite.is_none() && holds.is_none() {
        return Ok(None);
    }

    let (mut outgoing, mut changed) =
        read_request(client, head, head_bytes, destination, recording, context).await?;
    if let Some((rewriter, wants)) = rewrite {
        if outgoing.len() > MAX_REWRITE_BYTES {
            recording
                .rewrites
                .push("rules skipped: the request is larger than 8 MiB".into());
        } else {
            let chunked = matches!(head.framing(), Ok(Framing::Chunked));
            let (rewritten, notes) = rewrite_message(
                rewriter.as_ref(),
                RewriteDirection::Request,
                &destination.url,
                &outgoing,
                wants,
                chunked,
            );
            changed |= rewritten != outgoing;
            outgoing = rewritten;
            recording.rewrites.extend(notes);
        }
    }
    if let Some(holds) = holds {
        let before = outgoing.clone();
        outgoing = hold_request(outgoing, &head.method, destination, holds).await?;
        changed |= outgoing != before;
    }
    if changed {
        let mut sent = Capture::new(context.config.max_capture_bytes);
        sent.push(&outgoing);
        recording.original = Some(std::mem::replace(&mut recording.request, sent));
    }
    // A rewrite or an edit may change the method, which decides how to
    // read the response (HEAD has no body).
    let method = parse_request_head(&outgoing)
        .ok()
        .flatten()
        .map(|h| h.method)
        .unwrap_or_else(|| head.method.clone());
    Ok(Some((outgoing, method)))
}

/// A response that is read in full before the client gets it, so rules
/// can change its body or a person can edit it.
struct BufferedResponse<'a> {
    head: &'a [u8],
    framing: Framing,
    url: &'a str,
    /// The request's method, shown with a held response.
    method: &'a str,
    rewrite: Wants,
    hold: Option<&'a HoldController>,
}

/// Reads a response body in full, applies rules and holds it as asked,
/// then sends the result to the client.
async fn buffered_response(
    upstream: &mut Conn,
    client: &mut Conn,
    job: BufferedResponse<'_>,
    recording: &mut Recording,
    context: &Context,
) -> Result<(), Failure> {
    let mut buffer = CappedBuffer::new(MAX_REWRITE_BYTES);
    recording.response.push(job.head);
    relay_body(
        upstream,
        &mut buffer,
        job.framing,
        &mut recording.response,
        context.config.idle_timeout,
    )
    .await
    .map_err(|e| Failure::reply(502, format!("could not read the whole response: {e}")))?;
    let mut received = job.head.to_vec();
    received.extend_from_slice(&buffer.bytes);

    // Joined chunks are easier to read, edit and rewrite.
    let mut message = match job.framing {
        Framing::Chunked => match dechunk(&buffer.bytes) {
            Some(body) => {
                let mut joined = with_length(job.head, body.len());
                joined.extend_from_slice(&body);
                joined
            }
            None => received.clone(),
        },
        _ => received.clone(),
    };
    if let (Some(rewriter), true) = (context.rewriter.as_deref(), job.rewrite != Wants::Nothing) {
        let (rewritten, notes) = rewrite_message(
            rewriter,
            RewriteDirection::Response,
            job.url,
            &message,
            job.rewrite,
            false,
        );
        message = rewritten;
        recording.rewrites.extend(notes);
    }
    if let Some(holds) = job.hold {
        message = match holds.hold_response(job.method, job.url, message).await {
            Released::Forward(bytes) => bytes,
            Released::Dropped => {
                return Err(Failure::reply(502, "the response was dropped in KRYPTON"));
            }
            Released::TimedOut => {
                return Err(Failure::reply(
                    502,
                    "the response was held without a decision for too long, so it was dropped",
                ));
            }
        };
    }
    if message != received {
        let mut sent = Capture::new(context.config.max_capture_bytes);
        sent.push(&message);
        recording.original_response = Some(std::mem::replace(&mut recording.response, sent));
    }
    client
        .get_mut()
        .write_all(&message)
        .await
        .map_err(|e| Failure::closed(format!("relaying response failed: {e}")))
}

/// Whether a response can be read in full: framed by length or chunks and
/// at most 8 MiB.
fn bufferable(framing: Framing) -> bool {
    match framing {
        Framing::UntilClose => false,
        Framing::Length(n) => n <= MAX_REWRITE_BYTES as u64,
        Framing::None | Framing::Chunked => true,
    }
}

/// Whether the rules can see this response's body: it must be framed by
/// length or chunks, small enough, and not compressed.
fn body_rewritable(parsed: &ResponseHead, framing: Framing) -> Result<(), &'static str> {
    let encoded = parsed.header("content-encoding").is_some_and(|v| {
        !String::from_utf8_lossy(v)
            .trim()
            .eq_ignore_ascii_case("identity")
    });
    match framing {
        _ if encoded => Err("body rules skipped: the response is compressed"),
        Framing::UntilClose => Err("body rules skipped: the response has no length"),
        Framing::Length(n) if n > MAX_REWRITE_BYTES as u64 => {
            Err("body rules skipped: the response is larger than 8 MiB")
        }
        _ => Ok(()),
    }
}

async fn exchange(
    client: &mut Conn,
    head: &RequestHead,
    head_bytes: &[u8],
    destination: &Destination,
    recording: &mut Recording,
    pool: &mut Option<Pooled>,
    context: &Context,
) -> Result<Done, Failure> {
    let config = &context.config;
    let request_framing = head
        .framing()
        .map_err(|e| Failure::reply(400, e.to_string()))?;

    // A request that rules rewrite or that is held is read in full first.
    let prepared =
        prepare_request(client, head, head_bytes, destination, recording, context).await?;
    let method = prepared
        .as_ref()
        .map_or(head.method.as_str(), |(_, m)| m.as_str());

    let upstream_error =
        |e: std::io::Error| Failure::reply(502, format!("forwarding request failed: {e}"));
    let key = pool_key(&destination.origin);
    let mut reusable = pool.take().filter(|p| p.key == key).map(|p| p.conn);
    // A kept connection the server has since closed fails at once; the
    // request goes again on a fresh one, but only when nothing of its body
    // was streamed from the client, so nothing is sent twice.
    let replayable =
        prepared.is_some() || matches!(request_framing, Framing::None | Framing::Length(0));
    let head_out = prepared
        .is_none()
        .then(|| upstream_head(head, head_bytes, destination));
    if let Some((head_out, true)) = &head_out {
        let mut sent = Capture::new(config.max_capture_bytes);
        sent.push(head_out);
        recording.original = Some(std::mem::replace(&mut recording.request, sent));
    }
    let (mut upstream, first_head) = loop {
        let reused = reusable.is_some();
        let mut upstream = match reusable.take() {
            Some(conn) => conn,
            None => BufReader::new(
                destination
                    .origin
                    .connect(config.connect_timeout, config.upstream.as_ref())
                    .await
                    .map_err(|e| Failure::reply(e.status, e.message))?,
            ),
        };
        let sent = match (&prepared, &head_out) {
            (Some((bytes, _)), _) => upstream.get_mut().write_all(bytes).await,
            (None, Some((head_out, _))) => match upstream.get_mut().write_all(head_out).await {
                Ok(()) => relay_body(
                    client,
                    upstream.get_mut(),
                    request_framing,
                    &mut recording.request,
                    config.idle_timeout,
                )
                .await
                .map(|_| ()),
                Err(e) => Err(e),
            },
            (None, None) => Ok(()),
        };
        let sent = match sent {
            Ok(()) => upstream.get_mut().flush().await,
            Err(e) => Err(e),
        };
        if let Err(e) = sent {
            if reused && replayable {
                continue;
            }
            return Err(upstream_error(e));
        }
        match read_head(&mut upstream, config.max_head_bytes, config.idle_timeout).await {
            Ok(Some(response_head)) => break (upstream, response_head),
            Ok(None) | Err(_) if reused && replayable => continue,
            Ok(None) => {
                return Err(Failure::reply(
                    502,
                    "upstream closed the connection without responding",
                ));
            }
            Err(e) => {
                return Err(Failure::reply(
                    502,
                    format!("bad response from upstream: {e}"),
                ));
            }
        }
    };

    let mut next_head = Some(first_head);
    loop {
        let response_head = match next_head.take() {
            Some(response_head) => response_head,
            None => read_head(&mut upstream, config.max_head_bytes, config.idle_timeout)
                .await
                .map_err(|e| Failure::reply(502, format!("bad response from upstream: {e}")))?
                .ok_or_else(|| {
                    Failure::reply(502, "upstream closed the connection without responding")
                })?,
        };
        let parsed = parse_response_head(&response_head)
            .map_err(|e| Failure::reply(502, format!("bad response from upstream: {e}")))?
            .ok_or_else(|| Failure::reply(502, "incomplete response head from upstream"))?;

        recording.status = Some(parsed.status);
        let client_gone =
            |e: std::io::Error| Failure::closed(format!("relaying response failed: {e}"));

        let final_response = parsed.status != 101 && !parsed.is_informational();
        let framing = if final_response {
            parsed
                .framing(method)
                .map_err(|e| Failure::closed(format!("bad response framing: {e}")))?
        } else {
            Framing::None
        };
        let rewrite = context
            .rewriter
            .as_ref()
            .filter(|_| final_response)
            .map(|r| (r, r.wants(RewriteDirection::Response, &destination.url)))
            .filter(|(_, wants)| *wants != Wants::Nothing);

        let hold = context
            .holds
            .as_ref()
            .filter(|h| final_response && h.wants_response(&head.method, &destination.url));
        if hold.is_some() && !bufferable(framing) {
            debug!(url = %destination.url, "response cannot be held: no length or too large");
        }
        let body_rules = matches!(rewrite, Some((_, Wants::HeadAndBody)));
        let rewrite_body = body_rules && body_rewritable(&parsed, framing).is_ok();
        let hold = hold.filter(|_| bufferable(framing));

        match rewrite {
            _ if rewrite_body || hold.is_some() => {
                let rewrite_wants = match rewrite {
                    None => Wants::Nothing,
                    Some((_, Wants::HeadAndBody)) if !rewrite_body => {
                        if let Err(note) = body_rewritable(&parsed, framing) {
                            recording.rewrites.push(note.to_string());
                        }
                        Wants::Head
                    }
                    Some((_, wants)) => wants,
                };
                buffered_response(
                    &mut upstream,
                    client,
                    BufferedResponse {
                        head: &response_head,
                        framing,
                        url: &destination.url,
                        method: &head.method,
                        rewrite: rewrite_wants,
                        hold,
                    },
                    recording,
                    context,
                )
                .await?;
            }
            Some((rewriter, wants)) => {
                // Head rules only; the body streams as it arrives.
                if let Err(note) = body_rewritable(&parsed, framing)
                    && wants == Wants::HeadAndBody
                {
                    recording.rewrites.push(note.to_string());
                }
                let result = rewriter.rewrite(
                    RewriteDirection::Response,
                    &destination.url,
                    &response_head,
                    None,
                );
                recording.rewrites.extend(result.applied);
                recording.response.push(&result.head);
                if result.head != response_head {
                    let mut received = Capture::new(config.max_capture_bytes);
                    received.push(&response_head);
                    recording.original_response = Some(received);
                }
                client
                    .get_mut()
                    .write_all(&result.head)
                    .await
                    .map_err(client_gone)?;
                relay_streamed(&mut upstream, client, framing, recording, config).await?;
            }
            None => {
                recording.response.push(&response_head);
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
                relay_streamed(&mut upstream, client, framing, recording, config).await?;
            }
        }
        client.get_mut().flush().await.map_err(client_gone)?;

        let server_keeps = parsed.keeps_alive() && framing != Framing::UntilClose;
        if server_keeps {
            *pool = Some(Pooled {
                key,
                conn: upstream,
            });
        }
        return Ok(Done::Complete {
            keep_alive: head.keeps_alive() && server_keeps,
        });
    }
}

/// Relays a response body to the client as it arrives, recording it, and
/// keeping the original response's recording in step when one exists.
async fn relay_streamed(
    upstream: &mut Conn,
    client: &mut Conn,
    framing: Framing,
    recording: &mut Recording,
    config: &crate::ProxyConfig,
) -> Result<(), Failure> {
    let mut body = Capture::new(config.max_capture_bytes);
    relay_body(
        upstream,
        client.get_mut(),
        framing,
        &mut body,
        config.idle_timeout,
    )
    .await
    .map_err(|e| Failure::closed(format!("relaying response failed: {e}")))?;
    recording.response.append(&body);
    if let Some(original) = &mut recording.original_response {
        original.append(&body);
    }
    Ok(())
}

/// Handles CONNECT: intercepts the tunnel if interception is configured
/// and the policy allows it for this host, otherwise opens a blind tunnel.
async fn tunnel(mut client: Conn, head: RequestHead, head_bytes: Vec<u8>, context: &Arc<Context>) {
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
                id: Uuid::new_v4(),
                started_at: self.started_at,
                duration: self.clock.elapsed(),
                method: self.head.method.clone(),
                target: self.head.target.clone(),
                host: self.host.clone(),
                port: self.port,
                protocol: self.head.version.as_str().to_string(),
                request: request.finish(),
                original_request: None,
                response: None,
                original_response: None,
                rewrites: Vec::new(),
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
    let upstream = context.config.upstream.as_ref();
    let connected = match timed(context.config.connect_timeout, addr.connect(upstream)).await {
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
/// relays the requests inside to the real server over verified TLS. When
/// the client sends plain HTTP into the tunnel instead, the requests are
/// relayed and recorded without TLS on either side.
///
/// The client's first TLS message is read before choosing how to answer.
/// If the client offers HTTP/2, the real server is contacted first, and
/// the client is offered HTTP/2 only if the server agreed to it, so both
/// sides always speak the same version (ADR 0004). While holding is on,
/// connections stay on HTTP/1.1, because held requests are edited as
/// HTTP/1.1 text.
///
/// Individual requests are recorded as they complete. The CONNECT itself
/// is only recorded when interception fails.
async fn intercept_tunnel(
    mut client: Conn,
    tunnel: Tunnel,
    addr: ConnectAddr,
    intercept: &Intercept,
    context: &Arc<Context>,
) {
    if let Err(e) = client.get_mut().write_all(ESTABLISHED).await {
        debug!("client went away before the tunnel opened: {e}");
        return;
    }
    let idle = context.config.idle_timeout;

    // A TLS connection starts with a handshake record (0x16). Anything else
    // is plain HTTP sent through the tunnel, which is how browsers and
    // most libraries reach `ws://` servers through a proxy.
    let first = match timed(idle, client.fill_buf()).await {
        Ok([]) => return,
        Ok(bytes) => bytes[0],
        Err(e) => {
            let message = format!("client sent nothing into the tunnel: {e}");
            tunnel.record(context, Some(200), Some(message)).await;
            return;
        }
    };
    if first != TLS_HANDSHAKE {
        let origin = Arc::new(Origin {
            host: tunnel.host,
            port: tunnel.port,
            addr,
            tls: None,
        });
        Box::pin(session(client, Mode::Intercepted(origin), context)).await;
        return;
    }

    let buffered = client.buffer().to_vec();
    let raw = Prefixed::new(buffered, client.into_inner());
    let start = match timed(idle, LazyConfigAcceptor::new(Acceptor::default(), raw)).await {
        Ok(start) => start,
        Err(e) => {
            let message = format!("client TLS handshake failed: {e}");
            tunnel.record(context, Some(200), Some(message)).await;
            return;
        }
    };

    // Verify the upstream server under the name the client asked for, or
    // the CONNECT host when the client sent no SNI.
    let hello = start.client_hello();
    let name = hello
        .server_name()
        .map(str::to_string)
        .unwrap_or_else(|| tunnel.host.trim_matches(['[', ']']).to_string());
    let offers_h2 = hello
        .alpn()
        .is_some_and(|mut protocols| protocols.any(|p| p == b"h2"));
    let server_name = match ServerName::try_from(name) {
        Ok(name) => name,
        Err(e) => {
            let message = format!("invalid server name: {e}");
            tunnel.record(context, Some(200), Some(message)).await;
            return;
        }
    };

    // Holding and match-and-replace work on HTTP/1.1 messages, so while
    // either is on, connections stay on HTTP/1.1.
    let holding = context.holds.as_ref().is_some_and(|h| h.is_enabled())
        || context.rewriter.as_ref().is_some_and(|r| r.active());
    let mut h2_upstream = None;
    if offers_h2 && !holding {
        let connected = connect_tls(
            &addr,
            server_name.clone(),
            intercept.interceptor.upstream_config_h2(),
            context.config.connect_timeout,
            context.config.upstream.as_ref(),
        )
        .await;
        match connected {
            Ok(tls) if tls.get_ref().1.alpn_protocol() == Some(b"h2") => h2_upstream = Some(tls),
            // The server chose HTTP/1.1. This connection is closed and the
            // HTTP/1.1 path opens its own per request.
            Ok(_) => {}
            // Fall back to HTTP/1.1, where each request reports the failure.
            Err(e) => debug!(host = %tunnel.host, "could not connect ahead for HTTP/2: {e}"),
        }
    }

    let server_config = match intercept
        .interceptor
        .server_config(&tunnel.host, h2_upstream.is_some())
    {
        Ok(config) => config,
        Err(e) => {
            let message = format!("could not prepare interception: {e}");
            tunnel.record(context, Some(200), Some(message)).await;
            return;
        }
    };
    let tls = match timed(idle, start.into_stream(server_config)).await {
        Ok(tls) => tls,
        Err(e) => {
            let message = format!(
                "client TLS handshake failed: {e} (the client may not trust the KRYPTON CA)"
            );
            tunnel.record(context, Some(200), Some(message)).await;
            return;
        }
    };

    match h2_upstream {
        Some(upstream) => {
            h2relay::relay(tls, upstream, tunnel.host, tunnel.port, Arc::clone(context)).await;
        }
        None => {
            let origin = Arc::new(Origin {
                host: tunnel.host,
                port: tunnel.port,
                addr,
                tls: Some((server_name, intercept.interceptor.upstream_config())),
            });
            let client: Conn = BufReader::new(Box::new(tls));
            Box::pin(session(client, Mode::Intercepted(origin), context)).await;
        }
    }
}

/// Hands an exchange to the sink on a blocking thread and waits for it, so
/// a slow disk slows the client down instead of growing a queue.
pub(crate) async fn record(context: &Context, exchange: CapturedExchange) {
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

    fn tunnel_origin(authority: &str, tls: bool) -> Arc<Origin> {
        let (host, port, addr) = parse_authority(authority, None).expect("authority");
        let tls = tls.then(|| {
            let name = ServerName::try_from(host.clone()).expect("name");
            (name, krypton_tls::client_config().expect("config"))
        });
        Arc::new(Origin {
            host,
            port,
            addr,
            tls,
        })
    }

    #[test]
    fn intercepted_targets_build_https_urls() {
        let origin = tunnel_origin("shop.test:443", true);
        let d = Destination::within(&origin, "/cart?x=1").expect("valid");
        assert_eq!(d.url, "https://shop.test/cart?x=1");
        assert_eq!(d.origin_form, "/cart?x=1");
        assert!(Destination::within(&origin, "http://other.test/").is_err());

        let origin = tunnel_origin("shop.test:8443", true);
        assert_eq!(
            Destination::within(&origin, "/").expect("valid").url,
            "https://shop.test:8443/"
        );
    }

    #[test]
    fn plain_http_in_tunnels_builds_http_urls() {
        let origin = tunnel_origin("chat.test:80", false);
        assert_eq!(
            Destination::within(&origin, "/live").expect("valid").url,
            "http://chat.test/live"
        );
        let origin = tunnel_origin("chat.test:443", false);
        assert_eq!(
            Destination::within(&origin, "/live").expect("valid").url,
            "http://chat.test:443/live"
        );
    }
}
