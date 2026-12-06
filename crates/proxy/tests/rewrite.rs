//! Match-and-replace hooks: what the proxy buffers, re-frames and records.
//! The rules here are a fixed test rewriter; real rules live in the
//! application layer.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use krypton_proxy::{
    CaptureSink, CapturedExchange, Proxy, ProxyConfig, RewriteDirection, Rewriter, Rewritten, Wants,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

#[derive(Default)]
struct MemorySink(Mutex<Vec<CapturedExchange>>);

impl CaptureSink for MemorySink {
    fn record(&self, exchange: CapturedExchange) {
        self.0.lock().expect("lock").push(exchange);
    }
}

/// Adds `X-Test: 1` to requests, renames the `Server` header in
/// responses and replaces `secret` with `public` in response bodies.
struct TestRules;

fn replace(haystack: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < haystack.len() {
        if haystack[i..].starts_with(from) {
            out.extend_from_slice(to);
            i += from.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

impl Rewriter for TestRules {
    fn active(&self) -> bool {
        true
    }

    fn wants(&self, direction: RewriteDirection, url: &str) -> Wants {
        match direction {
            _ if url.contains("/untouched") => Wants::Nothing,
            RewriteDirection::Request => Wants::Head,
            RewriteDirection::Response => Wants::HeadAndBody,
        }
    }

    fn rewrite(
        &self,
        direction: RewriteDirection,
        _url: &str,
        head: &[u8],
        body: Option<&[u8]>,
    ) -> Rewritten {
        let mut applied = Vec::new();
        let head = match direction {
            RewriteDirection::Request => {
                applied.push("add test header".into());
                replace(head, b"\r\n\r\n", b"\r\nX-Test: 1\r\n\r\n")
            }
            RewriteDirection::Response => {
                applied.push("rename server".into());
                replace(head, b"Server: real", b"Server: fake")
            }
        };
        let body = body.map(|b| {
            let out = replace(b, b"secret", b"public");
            if out != b {
                applied.push("hide secret".into());
            }
            out
        });
        // Body edits here keep the length, so the head needs no fixing.
        Rewritten {
            head,
            body,
            applied,
        }
    }
}

/// Answers each connection with the next canned response and reports the
/// request head it got.
async fn origin(replies: Vec<&'static [u8]>) -> (SocketAddr, mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        for reply in replies {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if sock.read(&mut byte).await.expect("read") == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            let _ = tx.send(String::from_utf8_lossy(&head).into_owned());
            sock.write_all(reply).await.expect("reply");
        }
    });
    (addr, rx)
}

async fn run(origin: SocketAddr, path: &str) -> (String, CapturedExchange) {
    let sink = Arc::new(MemorySink::default());
    let config = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        idle_timeout: Duration::from_secs(5),
        ..ProxyConfig::default()
    };
    let proxy = Proxy::bind(config, sink.clone())
        .await
        .expect("bind")
        .with_rewriter(Arc::new(TestRules));
    let addr = proxy.local_addr().expect("addr");
    let (_stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(proxy.run(async {
        let _ = stopped.await;
    }));
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(
        format!("GET http://{origin}{path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .expect("write");
    let mut response = Vec::new();
    s.read_to_end(&mut response).await.expect("read");
    for _ in 0..200 {
        if let Some(ex) = sink.0.lock().expect("lock").pop() {
            return (String::from_utf8_lossy(&response).into_owned(), ex);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("nothing recorded");
}

fn text(message: &Option<krypton_proxy::CapturedMessage>) -> String {
    String::from_utf8_lossy(&message.as_ref().expect("message").bytes).into_owned()
}

#[tokio::test]
async fn requests_and_chunked_responses_are_rewritten_and_recorded() {
    let reply: &[u8] = b"HTTP/1.1 200 OK\r\nServer: real\r\nTransfer-Encoding: chunked\r\n\r\n\
        6\r\nsecret\r\n5\r\n data\r\n0\r\n\r\n";
    let (origin, mut seen) = origin(vec![reply]).await;
    let (response, ex) = run(origin, "/a").await;

    let head = seen.recv().await.expect("origin saw a request");
    assert!(head.ends_with("X-Test: 1\r\n\r\n"), "{head}");
    assert!(text(&ex.original_request).ends_with("Connection: close\r\n\r\n"));

    // The client gets the body whole, with a length instead of chunks.
    assert_eq!(
        response,
        "HTTP/1.1 200 OK\r\nServer: fake\r\nContent-Length: 11\r\n\r\npublic data"
    );
    assert_eq!(text(&ex.response), response);
    assert_eq!(text(&ex.original_response), String::from_utf8_lossy(reply));
    assert_eq!(
        ex.rewrites,
        ["add test header", "rename server", "hide secret"]
    );
}

#[tokio::test]
async fn compressed_bodies_get_head_rules_only() {
    let reply: &[u8] = b"HTTP/1.1 200 OK\r\nServer: real\r\nContent-Encoding: gzip\r\n\
        Content-Length: 6\r\n\r\nsecret";
    let (origin, _seen) = origin(vec![reply]).await;
    let (response, ex) = run(origin, "/z").await;
    assert!(
        response
            .ends_with("Server: fake\r\nContent-Encoding: gzip\r\nContent-Length: 6\r\n\r\nsecret"),
        "{response}"
    );
    assert!(
        ex.rewrites
            .contains(&"body rules skipped: the response is compressed".to_string())
    );
    assert_eq!(text(&ex.original_response), String::from_utf8_lossy(reply));
}

#[tokio::test]
async fn urls_without_rules_stream_untouched() {
    let reply: &[u8] = b"HTTP/1.1 200 OK\r\nServer: real\r\nContent-Length: 6\r\n\r\nsecret";
    let (origin, mut seen) = origin(vec![reply]).await;
    let (response, ex) = run(origin, "/untouched").await;
    assert_eq!(response.as_bytes(), reply);
    assert!(!seen.recv().await.expect("head").contains("X-Test"));
    assert!(ex.rewrites.is_empty());
    assert!(ex.original_request.is_none() && ex.original_response.is_none());
}
