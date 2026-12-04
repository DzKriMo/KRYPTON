//! HTTP/2 relay spike.
//!
//! Question: can KRYPTON relay HTTP/2 stream by stream with the `h2` crate
//! and record each stream as an exchange, and what would a record hold?
//!
//! Runs three parts in one process over cleartext HTTP/2 (prior
//! knowledge), since TLS and ALPN are already handled by the proxy:
//!
//! client --h2--> relay --h2--> origin
//!
//! The client sends concurrent requests that cover the cases a real
//! implementation must handle: a plain GET, a 256 KiB upload that needs
//! flow control in both directions, and a response with trailers. The
//! relay prints what it would record for each stream.

use std::time::Instant;

use bytes::Bytes;
use h2::{RecvStream, SendStream};
use http::{HeaderMap, Request, Response};
use tokio::net::{TcpListener, TcpStream};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// What the relay learns about one stream. This is the shape an HTTP/2
/// exchange record would take.
#[derive(Debug)]
struct StreamRecord {
    stream_id: u32,
    method: String,
    uri: String,
    request_headers: Vec<(String, String)>,
    request_body: usize,
    request_data_frames: usize,
    request_trailers: Option<Vec<(String, String)>>,
    status: u16,
    response_headers: Vec<(String, String)>,
    response_body: usize,
    response_data_frames: usize,
    response_trailers: Option<Vec<(String, String)>>,
    micros: u128,
}

fn pairs(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| (k.to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned()))
        .collect()
}

/// Sends `data` respecting the peer's flow control window.
async fn send_all(stream: &mut SendStream<Bytes>, mut data: Bytes) -> Result<(), BoxError> {
    while !data.is_empty() {
        stream.reserve_capacity(data.len());
        let granted = std::future::poll_fn(|cx| stream.poll_capacity(cx))
            .await
            .ok_or("stream closed while waiting for capacity")??;
        if granted == 0 {
            continue;
        }
        stream.send_data(data.split_to(granted.min(data.len())), false)?;
    }
    Ok(())
}

/// Relays a body from `recv` to `send`, counting bytes and DATA frames and
/// returning any trailers. Ends the outgoing stream.
async fn relay_body(
    recv: &mut RecvStream,
    send: &mut SendStream<Bytes>,
) -> Result<(usize, usize, Option<HeaderMap>), BoxError> {
    let (mut bytes, mut frames) = (0, 0);
    while let Some(chunk) = recv.data().await {
        let chunk = chunk?;
        bytes += chunk.len();
        frames += 1;
        // Give the window back to the sender only as data moves on, so a
        // slow receiver slows the sender instead of filling memory.
        recv.flow_control().release_capacity(chunk.len())?;
        send_all(send, chunk).await?;
    }
    let trailers = recv.trailers().await?;
    match &trailers {
        Some(t) => send.send_trailers(t.clone())?,
        None => send.send_data(Bytes::new(), true)?,
    }
    Ok((bytes, frames, trailers))
}

async fn origin(listener: TcpListener) -> Result<(), BoxError> {
    loop {
        let (tcp, _) = listener.accept().await?;
        tokio::spawn(async move {
            let mut conn = h2::server::handshake(tcp).await?;
            while let Some(accepted) = conn.accept().await {
                let (request, mut respond) = accepted?;
                tokio::spawn(async move {
                    let path = request.uri().path().to_string();
                    let mut body = request.into_body();
                    let mut received = 0;
                    while let Some(chunk) = body.data().await {
                        let chunk = chunk?;
                        received += chunk.len();
                        body.flow_control().release_capacity(chunk.len())?;
                    }
                    let response = Response::builder()
                        .status(200)
                        .header("content-type", "text/plain")
                        .header("x-origin-path", &path)
                        .body(())?;
                    let with_trailers = path == "/trailers";
                    let mut send = respond.send_response(response, false)?;
                    send_all(&mut send, Bytes::from(format!("{path} got {received} bytes"))).await?;
                    if with_trailers {
                        let mut trailers = HeaderMap::new();
                        trailers.insert("grpc-status", "0".parse()?);
                        send.send_trailers(trailers)?;
                    } else {
                        send.send_data(Bytes::new(), true)?;
                    }
                    Ok::<_, BoxError>(())
                });
            }
            Ok::<_, BoxError>(())
        });
    }
}

async fn relay(listener: TcpListener, origin: std::net::SocketAddr) -> Result<(), BoxError> {
    loop {
        let (client_tcp, _) = listener.accept().await?;
        tokio::spawn(async move {
            // One upstream connection per client connection; streams map
            // one to one.
            let upstream_tcp = TcpStream::connect(origin).await?;
            let (upstream, upstream_conn) = h2::client::handshake(upstream_tcp).await?;
            tokio::spawn(upstream_conn);
            let mut conn = h2::server::handshake(client_tcp).await?;
            while let Some(accepted) = conn.accept().await {
                let (request, mut respond) = accepted?;
                let mut upstream = upstream.clone();
                tokio::spawn(async move {
                    let started = Instant::now();
                    let stream_id = respond.stream_id().as_u32();
                    let (parts, mut client_body) = request.into_parts();
                    let request_headers = pairs(&parts.headers);
                    let forward = Request::from_parts(parts.clone(), ());

                    upstream = upstream.ready().await?;
                    let (response_future, mut upstream_send) =
                        upstream.send_request(forward, client_body.is_end_stream())?;
                    let (req_bytes, req_frames, req_trailers) = if client_body.is_end_stream() {
                        (0, 0, None)
                    } else {
                        relay_body(&mut client_body, &mut upstream_send).await?
                    };

                    let response = response_future.await?;
                    let (resp_parts, mut upstream_body) = response.into_parts();
                    let response_headers = pairs(&resp_parts.headers);
                    let status = resp_parts.status.as_u16();
                    let end = upstream_body.is_end_stream();
                    let mut client_send =
                        respond.send_response(Response::from_parts(resp_parts, ()), end)?;
                    let (resp_bytes, resp_frames, resp_trailers) = if end {
                        (0, 0, None)
                    } else {
                        relay_body(&mut upstream_body, &mut client_send).await?
                    };

                    let record = StreamRecord {
                        stream_id,
                        method: parts.method.to_string(),
                        uri: parts.uri.to_string(),
                        request_headers,
                        request_body: req_bytes,
                        request_data_frames: req_frames,
                        request_trailers: req_trailers.as_ref().map(pairs),
                        status,
                        response_headers,
                        response_body: resp_bytes,
                        response_data_frames: resp_frames,
                        response_trailers: resp_trailers.as_ref().map(pairs),
                        micros: started.elapsed().as_micros(),
                    };
                    println!("{record:#?}");
                    Ok::<_, BoxError>(())
                });
            }
            Ok::<_, BoxError>(())
        });
    }
}

async fn client(relay: std::net::SocketAddr) -> Result<(), BoxError> {
    let tcp = TcpStream::connect(relay).await?;
    let (sender, conn) = h2::client::handshake(tcp).await?;
    tokio::spawn(conn);

    let upload = Bytes::from(vec![b'x'; 256 * 1024]);
    let mut tasks = Vec::new();
    for (method, path, body) in [
        ("GET", "/plain", None),
        ("POST", "/upload", Some(upload)),
        ("GET", "/trailers", None),
    ] {
        let sender = sender.clone();
        tasks.push(tokio::spawn(async move {
            let request = Request::builder()
                .method(method)
                .uri(format!("http://{relay}{path}"))
                .header("user-agent", "krypton-spike")
                .header("cookie", "a=1")
                .header("cookie", "b=2")
                .body(())?;
            let mut sender = sender.ready().await?;
            let (response, mut send) = sender.send_request(request, body.is_none())?;
            if let Some(body) = body {
                send_all(&mut send, body).await?;
                send.send_data(Bytes::new(), true)?;
            }
            let response = response.await?;
            let status = response.status();
            let mut body = response.into_body();
            let mut text = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk?;
                body.flow_control().release_capacity(chunk.len())?;
                text.extend_from_slice(&chunk);
            }
            let trailers = body.trailers().await?;
            Ok::<_, BoxError>(format!(
                "client: {method} {path} -> {status} {:?} trailers={:?}",
                String::from_utf8_lossy(&text),
                trailers.map(|t| pairs(&t))
            ))
        }));
    }
    for task in tasks {
        println!("{}", task.await??);
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let relay_listener = TcpListener::bind("127.0.0.1:0").await?;
    let relay_addr = relay_listener.local_addr()?;
    tokio::spawn(origin(origin_listener));
    tokio::spawn(relay(relay_listener, origin_addr));
    client(relay_addr).await?;
    // Let the relay finish printing its records.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    Ok(())
}
