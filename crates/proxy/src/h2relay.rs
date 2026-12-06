//! HTTP/2 inside intercepted TLS tunnels, as decided in
//! `docs/decisions/0004-http2-support.md`.
//!
//! Each client stream becomes one stream on a single upstream connection.
//! Bodies are relayed as they arrive, and flow-control capacity is given
//! back to the sender only after the data has moved on, so a slow peer
//! slows the other side down instead of filling memory.
//!
//! HTTP/2 has no text form on the wire, so each stream is recorded as a
//! normalized message: a request line or status line with the version
//! `HTTP/2`, the headers in the order `h2` reports them, then the body.
//! Response trailers follow the body under a `[trailers]` line. The
//! exchange's protocol is `HTTP/2`, which tells readers the text is not
//! the bytes that crossed the wire.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use h2::client::SendRequest;
use h2::server::SendResponse;
use h2::{RecvStream, SendStream};
use http::request::Parts as RequestParts;
use http::response::Parts as ResponseParts;
use http::{HeaderMap, Request, Response};
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::task::JoinSet;
use tracing::debug;

use crate::Context;
use crate::capture::{Capture, CapturedExchange};
use crate::connection::record;

pub(crate) const PROTOCOL: &str = "HTTP/2";

/// Where the streams of one tunnel go, for URLs and records.
struct Origin {
    host: String,
    port: u16,
}

impl Origin {
    fn url(&self, path: &str) -> String {
        if self.port == 443 {
            format!("https://{}{path}", self.host)
        } else {
            format!("https://{}:{}{path}", self.host, self.port)
        }
    }
}

/// Relays HTTP/2 between an intercepted client and the real server until
/// either side closes.
pub(crate) async fn relay<C, U>(
    client: C,
    upstream: U,
    host: String,
    port: u16,
    context: Arc<Context>,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sender, connection) = match h2::client::handshake(upstream).await {
        Ok(parts) => parts,
        Err(e) => {
            debug!(host, "HTTP/2 handshake with the server failed: {e}");
            return;
        }
    };
    let driver = tokio::spawn(async move {
        if let Err(e) = connection.await {
            debug!("upstream HTTP/2 connection ended: {e}");
        }
    });
    let mut server = match h2::server::handshake(client).await {
        Ok(server) => server,
        Err(e) => {
            debug!(host, "HTTP/2 handshake with the client failed: {e}");
            driver.abort();
            return;
        }
    };

    let origin = Arc::new(Origin { host, port });
    let mut streams = JoinSet::new();
    loop {
        tokio::select! {
            accepted = server.accept() => match accepted {
                Some(Ok((request, respond))) => {
                    streams.spawn(relay_stream(
                        request,
                        respond,
                        sender.clone(),
                        Arc::clone(&origin),
                        Arc::clone(&context),
                    ));
                }
                Some(Err(e)) => {
                    debug!("client HTTP/2 connection ended: {e}");
                    break;
                }
                None => break,
            },
            Some(_) = streams.join_next(), if !streams.is_empty() => {}
        }
    }
    while streams.join_next().await.is_some() {}
    driver.abort();
}

/// What has been seen of one stream so far.
struct StreamState {
    request: Capture,
    response: Capture,
    status: Option<u16>,
    /// Whether response headers have gone to the client. After that, a
    /// failure can only reset the stream.
    responded: bool,
}

async fn relay_stream(
    request: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    sender: SendRequest<Bytes>,
    origin: Arc<Origin>,
    context: Arc<Context>,
) {
    let started_at = OffsetDateTime::now_utc();
    let clock = Instant::now();
    let config = &context.config;
    let (parts, mut body) = request.into_parts();
    let url = origin.url(parts.uri.path_and_query().map_or("/", |p| p.as_str()));

    let mut state = StreamState {
        request: Capture::new(config.max_capture_bytes),
        response: Capture::new(config.max_capture_bytes),
        status: None,
        responded: false,
    };
    state.request.push(&render_request_head(&parts));

    let result = forward_stream(
        &parts,
        &mut body,
        &mut respond,
        sender,
        &mut state,
        config.idle_timeout,
    )
    .await;

    let error = match result {
        Ok(()) => None,
        Err(message) => {
            if !state.responded {
                let reply = Response::builder()
                    .status(502)
                    .header("content-type", "text/plain; charset=utf-8")
                    .body(());
                if let Ok(reply) = reply {
                    if let Ok(mut send) = respond.send_response(reply, false) {
                        let text = format!("KRYPTON proxy: {message}\n");
                        let _ = send.send_data(Bytes::from(text), true);
                    }
                }
            }
            Some(message)
        }
    };

    record(
        &context,
        CapturedExchange {
            id: uuid::Uuid::new_v4(),
            started_at,
            duration: clock.elapsed(),
            method: parts.method.to_string(),
            target: url,
            host: origin.host.clone(),
            port: origin.port,
            protocol: PROTOCOL.to_string(),
            request: state.request.finish(),
            original_request: None,
            response: (!state.response.is_empty()).then(|| state.response.finish()),
            original_response: None,
            rewrites: Vec::new(),
            status: state.status,
            error,
            tunnel: false,
        },
    )
    .await;
}

async fn forward_stream(
    parts: &RequestParts,
    body: &mut RecvStream,
    respond: &mut SendResponse<Bytes>,
    sender: SendRequest<Bytes>,
    state: &mut StreamState,
    idle: Duration,
) -> Result<(), String> {
    let mut sender = tokio::time::timeout(idle, sender.ready())
        .await
        .map_err(|_| "timed out waiting for the upstream connection".to_string())?
        .map_err(|e| format!("the upstream HTTP/2 connection failed: {e}"))?;

    let end = body.is_end_stream();
    let (response, mut upstream_send) = sender
        .send_request(Request::from_parts(parts.clone(), ()), end)
        .map_err(|e| format!("sending the request upstream failed: {e}"))?;
    if !end {
        relay_data(body, &mut upstream_send, &mut state.request, idle)
            .await
            .map_err(|e| format!("relaying the request body failed: {e}"))?;
    }

    let response = tokio::time::timeout(idle, response)
        .await
        .map_err(|_| "timed out waiting for the response".to_string())?
        .map_err(|e| format!("the server did not respond: {e}"))?;
    let (response_parts, mut response_body) = response.into_parts();
    state.status = Some(response_parts.status.as_u16());
    state.response.push(&render_response_head(&response_parts));

    let end = response_body.is_end_stream();
    let mut client_send = respond
        .send_response(Response::from_parts(response_parts, ()), end)
        .map_err(|e| format!("relaying the response failed: {e}"))?;
    state.responded = true;
    if !end {
        let trailers = relay_data(
            &mut response_body,
            &mut client_send,
            &mut state.response,
            idle,
        )
        .await
        .map_err(|e| format!("relaying the response body failed: {e}"))?;
        if let Some(trailers) = trailers {
            state.response.push(&render_trailers(&trailers));
        }
    }
    Ok(())
}

/// Moves a body from `recv` to `send`, recording it, then passes on any
/// trailers and ends the outgoing stream.
async fn relay_data(
    recv: &mut RecvStream,
    send: &mut SendStream<Bytes>,
    capture: &mut Capture,
    idle: Duration,
) -> Result<Option<HeaderMap>, String> {
    loop {
        let next = tokio::time::timeout(idle, recv.data())
            .await
            .map_err(|_| "timed out waiting for data".to_string())?;
        let Some(chunk) = next else {
            break;
        };
        let chunk = chunk.map_err(|e| e.to_string())?;
        let len = chunk.len();
        capture.push(&chunk);
        send_all(send, chunk, idle).await?;
        recv.flow_control()
            .release_capacity(len)
            .map_err(|e| e.to_string())?;
    }
    let trailers = tokio::time::timeout(idle, recv.trailers())
        .await
        .map_err(|_| "timed out waiting for trailers".to_string())?
        .map_err(|e| e.to_string())?;
    match &trailers {
        Some(t) => send.send_trailers(t.clone()),
        None => send.send_data(Bytes::new(), true),
    }
    .map_err(|e| e.to_string())?;
    Ok(trailers)
}

/// Sends `data` within the peer's flow-control window.
async fn send_all(
    send: &mut SendStream<Bytes>,
    mut data: Bytes,
    idle: Duration,
) -> Result<(), String> {
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let granted = tokio::time::timeout(idle, std::future::poll_fn(|cx| send.poll_capacity(cx)))
            .await
            .map_err(|_| "timed out waiting for flow-control capacity".to_string())?
            .ok_or_else(|| "the stream closed while sending".to_string())?
            .map_err(|e| e.to_string())?;
        if granted == 0 {
            continue;
        }
        let take = granted.min(data.len());
        send.send_data(data.split_to(take), false)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn push_headers(out: &mut Vec<u8>, headers: &HeaderMap) {
    for (name, value) in headers {
        out.extend_from_slice(name.as_str().as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
}

/// `METHOD path HTTP/2`, then a `host` line from `:authority` if there is
/// no host header, then the headers.
pub(crate) fn render_request_head(parts: &RequestParts) -> Vec<u8> {
    let path = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    let mut out = format!("{} {path} {PROTOCOL}\r\n", parts.method).into_bytes();
    if !parts.headers.contains_key(http::header::HOST) {
        if let Some(authority) = parts.uri.authority() {
            out.extend_from_slice(format!("host: {authority}\r\n").as_bytes());
        }
    }
    push_headers(&mut out, &parts.headers);
    out.extend_from_slice(b"\r\n");
    out
}

pub(crate) fn render_response_head(parts: &ResponseParts) -> Vec<u8> {
    let mut out = format!("{PROTOCOL} {}\r\n", parts.status.as_u16()).into_bytes();
    push_headers(&mut out, &parts.headers);
    out.extend_from_slice(b"\r\n");
    out
}

fn render_trailers(trailers: &HeaderMap) -> Vec<u8> {
    let mut out = b"\r\n[trailers]\r\n".to_vec();
    push_headers(&mut out, trailers);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_render_with_host_from_authority() {
        let request = Request::builder()
            .method("POST")
            .uri("https://shop.test/cart?x=1")
            .header("content-type", "application/json")
            .header("cookie", "a=1")
            .header("cookie", "b=2")
            .body(())
            .expect("request");
        let (parts, ()) = request.into_parts();
        assert_eq!(
            String::from_utf8(render_request_head(&parts)).expect("utf8"),
            "POST /cart?x=1 HTTP/2\r\nhost: shop.test\r\ncontent-type: application/json\r\ncookie: a=1\r\ncookie: b=2\r\n\r\n"
        );
    }

    #[test]
    fn responses_and_trailers_render() {
        let response = Response::builder()
            .status(204)
            .header("server", "test")
            .body(())
            .expect("response");
        let (parts, ()) = response.into_parts();
        assert_eq!(
            render_response_head(&parts),
            b"HTTP/2 204\r\nserver: test\r\n\r\n"
        );
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", "0".parse().expect("value"));
        assert_eq!(
            render_trailers(&trailers),
            b"\r\n[trailers]\r\ngrpc-status: 0\r\n"
        );
    }
}
