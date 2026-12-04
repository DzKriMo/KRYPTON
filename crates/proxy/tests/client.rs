use std::time::Duration;

use krypton_proxy::client::{ClientOptions, prepare};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn options() -> ClientOptions {
    let mut options = ClientOptions::new(krypton_tls::client_config().expect("tls config"));
    options.connect_timeout = Duration::from_secs(5);
    options.idle_timeout = Duration::from_secs(5);
    options
}

/// Accepts one connection, waits for `expect_end`, replies with `reply`.
async fn origin(
    expect_end: &'static [u8],
    reply: &'static [u8],
) -> (u16, tokio::task::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut received = Vec::new();
        let mut buf = [0u8; 1024];
        while !received.ends_with(expect_end) {
            let n = sock.read(&mut buf).await.expect("read");
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
        }
        sock.write_all(reply).await.expect("write");
        received
    });
    (port, task)
}

#[tokio::test]
async fn sends_bytes_verbatim_and_reads_the_response() {
    // Deliberately odd: lowercase method, extra spaces in a header and a
    // Content-Length that matches the body. All of it must arrive as is.
    let request: &[u8] =
        b"post /a/../b HTTP/1.1\r\nHost: x\r\nX-Odd:   spaced  \r\nContent-Length: 3\r\n\r\nabc";
    let reply: &[u8] = b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok";
    let (port, received) = origin(b"abc", reply).await;

    let prepared = prepare(
        &format!("http://127.0.0.1:{port}"),
        request,
        options().tls.clone(),
    )
    .expect("prepare");
    assert_eq!(prepared.url(), format!("http://127.0.0.1:{port}/a/../b"));
    let sent = prepared.send(&options()).await;

    assert_eq!(received.await.expect("origin"), request);
    assert_eq!(sent.status, Some(201));
    assert_eq!(sent.response.expect("response").bytes, reply);
    assert!(sent.error.is_none());
}

#[tokio::test]
async fn reads_chunked_responses_to_the_end() {
    let reply: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n";
    let (port, _received) = origin(b"\r\n\r\n", reply).await;
    let prepared = prepare(
        &format!("http://127.0.0.1:{port}"),
        b"GET / HTTP/1.1\r\n\r\n",
        options().tls.clone(),
    )
    .expect("prepare");
    let sent = prepared.send(&options()).await;
    assert_eq!(sent.response.expect("response").bytes, reply);
}

#[tokio::test]
async fn connection_failures_are_reported_not_raised() {
    let closed = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = closed.local_addr().expect("addr").port();
    drop(closed);
    let prepared = prepare(
        &format!("http://127.0.0.1:{port}"),
        b"GET / HTTP/1.1\r\n\r\n",
        options().tls.clone(),
    )
    .expect("prepare");
    let sent = prepared.send(&options()).await;
    assert!(sent.error.expect("error").contains("could not connect"));
    assert!(sent.response.is_none());
    assert_eq!(sent.request.bytes, b"GET / HTTP/1.1\r\n\r\n");
}
