//! End-to-end tests: a real client talks to the proxy, which talks to a
//! small scripted origin server on localhost.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use krypton_proxy::{CaptureSink, CapturedExchange, Proxy, ProxyConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

#[derive(Default)]
struct MemorySink(Mutex<Vec<CapturedExchange>>);

impl CaptureSink for MemorySink {
    fn record(&self, exchange: CapturedExchange) {
        self.0.lock().expect("lock").push(exchange);
    }
}

impl MemorySink {
    fn take(&self) -> Vec<CapturedExchange> {
        std::mem::take(&mut *self.0.lock().expect("lock"))
    }

    /// The proxy relays a response before it records the exchange, so a
    /// client can see the reply slightly before the sink does.
    async fn wait_for(&self, count: usize) -> Vec<CapturedExchange> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while self.0.lock().expect("lock").len() < count {
            assert!(
                tokio::time::Instant::now() < deadline,
                "expected {count} captured exchanges"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.take()
    }
}

struct Harness {
    addr: SocketAddr,
    sink: Arc<MemorySink>,
    _stop: oneshot::Sender<()>,
}

async fn start_proxy(config: ProxyConfig) -> Harness {
    let sink = Arc::new(MemorySink::default());
    let config = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        idle_timeout: Duration::from_secs(5),
        connect_timeout: Duration::from_secs(5),
        ..config
    };
    let proxy = Proxy::bind(config, sink.clone()).await.expect("bind");
    let addr = proxy.local_addr().expect("addr");
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(proxy.run(async {
        let _ = stopped.await;
    }));
    Harness {
        addr,
        sink,
        _stop: stop,
    }
}

/// An origin that, for each scripted connection, reads until `expect_end`
/// is seen, replies with `reply`, and closes. Sends what each connection
/// received back to the test.
async fn start_origin(
    script: Vec<(&'static [u8], &'static [u8])>,
) -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        for (expect_end, reply) in script {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut received = Vec::new();
            let mut buf = [0u8; 4096];
            while !received.ends_with(expect_end) {
                let n = sock.read(&mut buf).await.expect("read");
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
            }
            tx.send(received).expect("send");
            sock.write_all(reply).await.expect("write");
        }
    });
    (addr, rx)
}

async fn read_to_end(stream: &mut TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut out))
        .await
        .expect("response in time")
        .expect("read");
    out
}

async fn read_exactly(stream: &mut TcpStream, n: usize) -> Vec<u8> {
    let mut out = vec![0; n];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut out))
        .await
        .expect("response in time")
        .expect("read");
    out
}

#[tokio::test]
async fn forwards_and_captures_a_simple_request() {
    let reply: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
    let (origin, mut seen) = start_origin(vec![(b"\r\n\r\n", reply)]).await;
    let proxy = start_proxy(ProxyConfig::default()).await;

    let request = format!(
        "GET http://{origin}/a/../b%2f?x=1 HTTP/1.1\r\nHost: {origin}\r\nConnection: close\r\n\r\n"
    );
    let mut client = TcpStream::connect(proxy.addr).await.expect("connect");
    client.write_all(request.as_bytes()).await.expect("write");
    assert_eq!(read_to_end(&mut client).await, reply);

    let forwarded =
        String::from_utf8(seen.recv().await.expect("origin saw request")).expect("utf8");
    assert!(
        forwarded.starts_with("GET /a/../b%2f?x=1 HTTP/1.1\r\n"),
        "path must not be normalized: {forwarded}"
    );

    let captured = proxy.sink.take();
    assert_eq!(captured.len(), 1);
    let ex = &captured[0];
    assert_eq!(ex.method, "GET");
    assert_eq!(ex.status, Some(200));
    assert_eq!(ex.request.bytes, request.as_bytes());
    assert_eq!(ex.response.as_ref().expect("response").bytes, reply);
    assert_eq!(ex.port, origin.port());
    assert!(ex.error.is_none());
    assert!(!ex.tunnel);
}

#[tokio::test]
async fn relays_chunked_bodies_verbatim() {
    let reply: &[u8] = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    let (origin, mut seen) = start_origin(vec![(b"0\r\n\r\n", reply)]).await;
    let proxy = start_proxy(ProxyConfig::default()).await;

    let request = format!(
        "POST http://{origin}/upload HTTP/1.1\r\nHost: {origin}\r\nTransfer-Encoding: chunked\r\n\r\n5;x=y\r\nhello\r\n0\r\n\r\n"
    );
    let mut client = TcpStream::connect(proxy.addr).await.expect("connect");
    client.write_all(request.as_bytes()).await.expect("write");
    assert_eq!(read_to_end(&mut client).await, reply);

    let forwarded = seen.recv().await.expect("origin saw request");
    assert!(forwarded.ends_with(b"\r\n\r\n5;x=y\r\nhello\r\n0\r\n\r\n"));

    let ex = proxy.sink.take().remove(0);
    assert_eq!(ex.request.bytes, request.as_bytes());
    assert_eq!(ex.response.expect("response").bytes, reply);
}

#[tokio::test]
async fn keeps_the_client_connection_alive() {
    let first: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n1";
    let second: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Length: 1\r\n\r\n2";
    let (origin, _seen) = start_origin(vec![(b"\r\n\r\n", first), (b"\r\n\r\n", second)]).await;
    let proxy = start_proxy(ProxyConfig::default()).await;

    let mut client = TcpStream::connect(proxy.addr).await.expect("connect");
    for (path, expected) in [("/one", first), ("/two", second)] {
        let request = format!("GET http://{origin}{path} HTTP/1.1\r\nHost: {origin}\r\n\r\n");
        client.write_all(request.as_bytes()).await.expect("write");
        assert_eq!(read_exactly(&mut client, expected.len()).await, expected);
    }

    let statuses: Vec<_> = proxy
        .sink
        .wait_for(2)
        .await
        .iter()
        .map(|e| e.status)
        .collect();
    assert_eq!(statuses, vec![Some(200), Some(404)]);
}

#[tokio::test]
async fn rejects_ambiguous_framing_without_contacting_the_origin() {
    let (origin, mut seen) = start_origin(vec![]).await;
    let proxy = start_proxy(ProxyConfig::default()).await;

    let request = format!(
        "POST http://{origin}/ HTTP/1.1\r\nHost: {origin}\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
    );
    let mut client = TcpStream::connect(proxy.addr).await.expect("connect");
    client.write_all(request.as_bytes()).await.expect("write");
    let response = String::from_utf8(read_to_end(&mut client).await).expect("utf8");
    assert!(response.starts_with("HTTP/1.1 400 "), "{response}");

    let ex = proxy.sink.take().remove(0);
    assert!(ex.error.expect("error").contains("Transfer-Encoding"));
    assert!(ex.response.is_none());
    assert!(seen.try_recv().is_err(), "origin must not be contacted");
}

#[tokio::test]
async fn origin_form_requests_are_refused() {
    let proxy = start_proxy(ProxyConfig::default()).await;
    let mut client = TcpStream::connect(proxy.addr).await.expect("connect");
    client
        .write_all(b"GET /index.html HTTP/1.1\r\nHost: a.test\r\n\r\n")
        .await
        .expect("write");
    let response = String::from_utf8(read_to_end(&mut client).await).expect("utf8");
    assert!(response.starts_with("HTTP/1.1 400 "));
    assert!(proxy.sink.take().is_empty());
}

#[tokio::test]
async fn unreachable_origin_gives_502_and_is_recorded() {
    let closed = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = closed.local_addr().expect("addr").port();
    drop(closed);
    let proxy = start_proxy(ProxyConfig::default()).await;

    let mut client = TcpStream::connect(proxy.addr).await.expect("connect");
    client
        .write_all(format!("GET http://127.0.0.1:{port}/ HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .expect("write");
    let response = String::from_utf8(read_to_end(&mut client).await).expect("utf8");
    assert!(response.starts_with("HTTP/1.1 502 "), "{response}");

    let ex = proxy.sink.take().remove(0);
    assert!(ex.error.expect("error").contains("could not connect"));
    assert_eq!(ex.status, None);
}

#[tokio::test]
async fn large_bodies_are_forwarded_in_full_but_captured_up_to_the_limit() {
    static REPLY: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let reply = REPLY.get_or_init(|| {
        let mut r =
            b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n".to_vec();
        r.extend(std::iter::repeat_n(b'x', 100_000));
        r
    });
    let (origin, _seen) = start_origin(vec![(b"\r\n\r\n", reply.as_slice())]).await;
    let proxy = start_proxy(ProxyConfig {
        max_capture_bytes: 1000,
        ..ProxyConfig::default()
    })
    .await;

    let mut client = TcpStream::connect(proxy.addr).await.expect("connect");
    client
        .write_all(format!("GET http://{origin}/big HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .expect("write");
    assert_eq!(read_to_end(&mut client).await.len(), reply.len());

    let response = proxy.sink.take().remove(0).response.expect("response");
    assert_eq!(response.bytes.len(), 1000);
    assert_eq!(response.total_len, reply.len() as u64);
    assert!(response.truncated);
}

#[tokio::test]
async fn connect_opens_a_blind_tunnel() {
    let echo = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let echo_addr = echo.local_addr().expect("addr");
    tokio::spawn(async move {
        let (mut sock, _) = echo.accept().await.expect("accept");
        let mut buf = [0u8; 4];
        sock.read_exact(&mut buf).await.expect("read");
        sock.write_all(&buf).await.expect("write");
    });
    let proxy = start_proxy(ProxyConfig::default()).await;

    let mut client = TcpStream::connect(proxy.addr).await.expect("connect");
    client
        .write_all(format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n").as_bytes())
        .await
        .expect("write");
    let established = b"HTTP/1.1 200 Connection Established\r\n\r\n";
    assert_eq!(
        read_exactly(&mut client, established.len()).await,
        established
    );

    client.write_all(b"ping").await.expect("write");
    assert_eq!(read_exactly(&mut client, 4).await, b"ping");

    let ex = proxy.sink.take().remove(0);
    assert!(ex.tunnel);
    assert_eq!(ex.method, "CONNECT");
    assert_eq!(ex.target, echo_addr.to_string());
    assert_eq!(ex.status, Some(200));
}
