//! Single-packet races over HTTP/2 (ADR 0031): every copy of a request
//! is opened as a stream on one connection and sent but for its final
//! frame; then the final frames of all streams are queued together and
//! written in one go, so they reach the server in the same TCP packet,
//! or as close as the server's window allows. Network jitter, which the
//! last-byte method still has between connections, no longer applies.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Request, Uri};
use krypton_http_model::{find_head_end, parse_request_head};
use time::OffsetDateTime;
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

use crate::capture::Capture;
use crate::client::{ClientOptions, Prepared, Sent};
use crate::h2relay::{render_request_head, render_response_head};
use crate::origin::connect_tls;

/// How long the opening frames get to reach the server before the final
/// frames are released.
const SETTLE: Duration = Duration::from_millis(100);

/// Headers HTTP/2 does not carry.
const HOP_BY_HOP: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "te",
];

type Connection = h2::client::Connection<TlsStream<TcpStream>, Bytes>;

/// Runs `work` while keeping the connection moving. Fails if the
/// connection ends first.
async fn driving<F: Future>(connection: &mut Connection, work: F) -> Result<F::Output, String> {
    tokio::pin!(work);
    tokio::select! {
        biased;
        out = &mut work => Ok(out),
        ended = &mut *connection => Err(match ended {
            Ok(()) => "the server closed the HTTP/2 connection".to_string(),
            Err(e) => format!("the HTTP/2 connection failed: {e}"),
        }),
    }
}

/// The HTTP/2 form of an HTTP/1.1 request, and its body.
fn to_h2(prepared: &Prepared) -> Result<(Request<()>, Bytes), String> {
    let bytes = &prepared.bytes;
    let head_end = find_head_end(bytes).ok_or("the request has no end of head")?;
    let head = parse_request_head(&bytes[..head_end])
        .map_err(|e| e.to_string())?
        .ok_or("incomplete request head")?;
    let authority = head
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("host"))
        .map(|h| String::from_utf8_lossy(&h.value).into_owned())
        .unwrap_or_else(|| format!("{}:{}", prepared.origin.host, prepared.origin.port));
    let uri: Uri = format!("https://{authority}{}", head.target)
        .parse()
        .map_err(|e| format!("bad target: {e}"))?;
    let mut request = Request::builder().method(head.method.as_str()).uri(uri);
    for header in &head.headers {
        let name = header.name.to_ascii_lowercase();
        if HOP_BY_HOP.contains(&name.as_str()) {
            continue;
        }
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|e| e.to_string())?;
        let value = HeaderValue::from_bytes(&header.value).map_err(|e| e.to_string())?;
        request = request.header(name, value);
    }
    let request = request.body(()).map_err(|e| e.to_string())?;
    Ok((request, Bytes::copy_from_slice(&bytes[head_end..])))
}

/// One response, rendered as KRYPTON records HTTP/2 messages.
async fn read_response(
    response: h2::client::ResponseFuture,
    limit: usize,
) -> (Option<u16>, Capture, Option<String>) {
    let mut out = Capture::new(limit);
    let response = match response.await {
        Ok(response) => response,
        Err(e) => return (None, out, Some(format!("the stream failed: {e}"))),
    };
    let (parts, mut body) = response.into_parts();
    out.push(&render_response_head(&parts));
    while let Some(chunk) = body.data().await {
        match chunk {
            Ok(chunk) => {
                out.push(&chunk);
                let _ = body.flow_control().release_capacity(chunk.len());
            }
            Err(e) => {
                return (
                    Some(parts.status.as_u16()),
                    out,
                    Some(format!("reading the body failed: {e}")),
                );
            }
        }
    }
    (Some(parts.status.as_u16()), out, None)
}

/// Sends every request on one HTTP/2 connection, their final frames
/// together. All must go to the same HTTPS origin. Fails, sending
/// nothing more, if the server does not speak HTTP/2.
pub async fn send_together_h2(
    requests: &[Prepared],
    options: &ClientOptions,
) -> Result<Vec<Sent>, String> {
    let first = requests.first().ok_or("nothing to send")?;
    let origin = &first.origin;
    let Some((name, tls)) = &origin.tls else {
        return Err("an HTTP/2 race needs an https:// target".into());
    };
    let mut config = (**tls).clone();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let stream = connect_tls(
        &origin.addr,
        name.clone(),
        Arc::new(config),
        options.connect_timeout,
        options.upstream.as_ref(),
    )
    .await
    .map_err(|e| format!("could not connect to {}:{}: {e}", origin.host, origin.port))?;
    if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
        return Err("the server does not speak HTTP/2".into());
    }
    let (client, connection) = h2::client::handshake(stream)
        .await
        .map_err(|e| format!("the HTTP/2 handshake failed: {e}"))?;
    let mut connection = connection;

    // Open every stream and send all but its final frame.
    let mut pending = Vec::with_capacity(requests.len());
    let mut client = client;
    for prepared in requests {
        let (request, body) = to_h2(prepared)?;
        let mut shown = render_request_head(&request.clone().into_parts().0);
        shown.extend_from_slice(&body);
        client = driving(&mut connection, client.ready())
            .await?
            .map_err(|e| format!("the server refused a stream: {e}"))?;
        let (response, mut send) = client
            .send_request(request, false)
            .map_err(|e| format!("the server refused a stream: {e}"))?;
        let split = body.len().saturating_sub(1);
        if split > 0 {
            send.send_data(body.slice(..split), false)
                .map_err(|e| format!("sending a body failed: {e}"))?;
        }
        pending.push((response, send, body.slice(split..), shown));
    }
    driving(&mut connection, tokio::time::sleep(SETTLE)).await?;

    // Queue every final frame before the connection is polled again, so
    // they are written together.
    let started_at = OffsetDateTime::now_utc();
    let clock = Instant::now();
    let mut responses = Vec::with_capacity(pending.len());
    let mut shown_requests = Vec::with_capacity(pending.len());
    for (response, mut send, last, shown) in pending {
        send.send_data(last, true)
            .map_err(|e| format!("sending a final frame failed: {e}"))?;
        responses.push(read_response(response, options.max_capture_bytes));
        shown_requests.push(shown);
    }
    let answers = driving(&mut connection, futures_util::future::join_all(responses)).await?;
    let duration = clock.elapsed();
    Ok(answers
        .into_iter()
        .zip(shown_requests)
        .map(|((status, response, error), shown)| {
            let mut request = Capture::new(options.max_capture_bytes);
            request.push(&shown);
            Sent {
                started_at,
                duration,
                request: request.finish(),
                response: (!response.is_empty()).then(|| response.finish()),
                status,
                error,
                protocol: "HTTP/2",
            }
        })
        .collect())
}
