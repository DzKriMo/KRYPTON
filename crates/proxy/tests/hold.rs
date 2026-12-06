//! Holding requests end to end: a client goes through the proxy, the test
//! plays the person deciding, and a scripted origin shows what arrived.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use krypton_proxy::{
    CaptureSink, CapturedExchange, HeldKind, HeldRequest, HoldController, HoldDecision, HoldPolicy,
    Proxy, ProxyConfig,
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

impl MemorySink {
    async fn wait_for(&self, count: usize) -> Vec<CapturedExchange> {
        for _ in 0..500 {
            if self.0.lock().expect("lock").len() >= count {
                return std::mem::take(&mut *self.0.lock().expect("lock"));
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("expected {count} captured exchanges");
    }
}

/// Holds requests whose URL contains a marker.
struct HoldMarked;

impl HoldPolicy for HoldMarked {
    fn should_hold(&self, _method: &str, url: &str) -> bool {
        url.contains("/hold")
    }
}

struct Harness {
    addr: SocketAddr,
    sink: Arc<MemorySink>,
    holds: HoldController,
    _stop: oneshot::Sender<()>,
}

async fn start_proxy(timeout: Duration) -> Harness {
    let sink = Arc::new(MemorySink::default());
    let holds = HoldController::new(Arc::new(HoldMarked), timeout);
    holds.set_enabled(true);
    let config = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        idle_timeout: Duration::from_secs(5),
        connect_timeout: Duration::from_secs(5),
        ..ProxyConfig::default()
    };
    let proxy = Proxy::bind(config, sink.clone())
        .await
        .expect("bind")
        .with_holds(holds.clone());
    let addr = proxy.local_addr().expect("addr");
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(proxy.run(async {
        let _ = stopped.await;
    }));
    Harness {
        addr,
        sink,
        holds,
        _stop: stop,
    }
}

/// An origin that reports each request it receives (head plus `body_len`
/// bytes of body) and answers 200.
async fn origin(body_len: usize) -> (SocketAddr, mpsc::UnboundedReceiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut received = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let head_end = received.windows(4).position(|w| w == b"\r\n\r\n");
                if let Some(end) = head_end {
                    if received.len() >= end + 4 + body_len {
                        break;
                    }
                }
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => received.extend_from_slice(&buf[..n]),
                }
            }
            let _ = tx.send(received);
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });
    (addr, rx)
}

async fn wait_for_held(holds: &HoldController) -> HeldRequest {
    for _ in 0..500 {
        if let Some(first) = holds.pending().into_iter().next() {
            return first;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("nothing was held");
}

async fn send(proxy: SocketAddr, request: String) -> String {
    let mut client = TcpStream::connect(proxy).await.expect("connect");
    client.write_all(request.as_bytes()).await.expect("write");
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut out))
        .await
        .expect("response in time")
        .expect("read");
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn held_requests_can_be_edited_and_forwarded() {
    let (origin, mut seen) = origin(5).await;
    let proxy = start_proxy(Duration::from_secs(5)).await;
    let original = format!(
        "POST http://{origin}/hold/item HTTP/1.1\r\nHost: {origin}\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc"
    );
    let client = tokio::spawn(send(proxy.addr, original.clone()));

    let held = wait_for_held(&proxy.holds).await;
    assert_eq!(held.method, "POST");
    assert_eq!(held.url, format!("http://{origin}/hold/item"));
    // The person sees what the server would get: origin form.
    assert_eq!(
        String::from_utf8_lossy(&held.bytes),
        format!(
            "POST /hold/item HTTP/1.1\r\nHost: {origin}\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc"
        )
    );

    let edited = format!(
        "POST /hold/other HTTP/1.1\r\nHost: {origin}\r\nContent-Length: 5\r\nConnection: close\r\n\r\nedits"
    );
    assert!(
        proxy
            .holds
            .decide(held.id, HoldDecision::Forward(edited.clone().into_bytes()))
            .is_some()
    );

    assert!(client.await.expect("client").ends_with("ok"));
    assert_eq!(seen.recv().await.expect("origin"), edited.as_bytes());

    let ex = proxy.sink.wait_for(1).await.remove(0);
    assert_eq!(ex.request.bytes, edited.as_bytes());
    assert_eq!(
        ex.original_request.expect("original kept").bytes,
        original.as_bytes()
    );
    assert_eq!(ex.status, Some(200));
}

#[tokio::test]
async fn unedited_forwards_keep_a_single_copy() {
    let (origin, _seen) = origin(0).await;
    let proxy = start_proxy(Duration::from_secs(5)).await;
    let client = tokio::spawn(send(
        proxy.addr,
        format!("GET http://{origin}/hold HTTP/1.1\r\nConnection: close\r\n\r\n"),
    ));
    let held = wait_for_held(&proxy.holds).await;
    proxy
        .holds
        .decide(held.id, HoldDecision::Forward(held.bytes.clone()));
    assert!(client.await.expect("client").ends_with("ok"));
    let ex = proxy.sink.wait_for(1).await.remove(0);
    assert!(ex.original_request.is_none());
}

#[tokio::test]
async fn dropped_requests_never_reach_the_origin() {
    let (origin, mut seen) = origin(0).await;
    let proxy = start_proxy(Duration::from_secs(5)).await;
    let client = tokio::spawn(send(
        proxy.addr,
        format!("GET http://{origin}/hold HTTP/1.1\r\n\r\n"),
    ));
    let held = wait_for_held(&proxy.holds).await;
    proxy.holds.decide(held.id, HoldDecision::Drop);

    let response = client.await.expect("client");
    assert!(response.starts_with("HTTP/1.1 403 "), "{response}");
    let ex = proxy.sink.wait_for(1).await.remove(0);
    assert!(ex.error.expect("error").contains("dropped"));
    assert!(seen.try_recv().is_err());
}

#[tokio::test]
async fn unanswered_holds_are_dropped_not_sent() {
    let (origin, mut seen) = origin(0).await;
    let proxy = start_proxy(Duration::from_millis(100)).await;
    let response = send(
        proxy.addr,
        format!("GET http://{origin}/hold HTTP/1.1\r\n\r\n"),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 403 "), "{response}");
    assert!(seen.try_recv().is_err());
    let ex = proxy.sink.wait_for(1).await.remove(0);
    assert!(ex.error.expect("error").contains("too long"));
}

#[tokio::test]
async fn requests_the_policy_skips_pass_straight_through() {
    let (origin, mut seen) = origin(0).await;
    let proxy = start_proxy(Duration::from_secs(5)).await;
    let response = send(
        proxy.addr,
        format!("GET http://{origin}/free HTTP/1.1\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(response.ends_with("ok"));
    assert!(seen.recv().await.is_some());
    assert!(proxy.holds.pending().is_empty());
}

#[tokio::test]
async fn responses_are_held_after_their_request_and_can_be_edited() {
    let (origin, _seen) = origin(0).await;
    let proxy = start_proxy(Duration::from_secs(5)).await;
    proxy.holds.set_holds_responses(true);
    let addr = proxy.addr;
    let client = tokio::spawn(async move {
        send(
            addr,
            format!("GET http://{origin}/hold HTTP/1.1\r\nHost: x\r\n\r\n"),
        )
        .await
    });

    // First the request, forwarded unchanged.
    let request = wait_for_held(&proxy.holds).await;
    assert_eq!(request.kind, HeldKind::Request);
    proxy
        .holds
        .decide(request.id, HoldDecision::Forward(request.bytes.clone()))
        .expect("held");

    // Then the response, edited.
    let response = wait_for_held(&proxy.holds).await;
    assert_eq!(response.kind, HeldKind::Response);
    assert_eq!(
        (response.method.as_str(), response.url.as_str()),
        ("GET", format!("http://{origin}/hold").as_str())
    );
    assert!(response.bytes.ends_with(b"\r\n\r\nok"));
    let edited =
        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nedited".to_vec();
    proxy
        .holds
        .decide(response.id, HoldDecision::Forward(edited.clone()))
        .expect("held");

    assert_eq!(client.await.expect("client").as_bytes(), edited.as_slice());
    let ex = proxy.sink.wait_for(1).await.remove(0);
    assert_eq!(ex.response.expect("sent").bytes, edited);
    assert!(ex.original_response.expect("kept").bytes.ends_with(b"ok"));
}

#[tokio::test]
async fn dropped_responses_never_reach_the_client() {
    let (origin, _seen) = origin(0).await;
    let proxy = start_proxy(Duration::from_secs(5)).await;
    proxy.holds.set_holds_responses(true);
    let addr = proxy.addr;
    let client = tokio::spawn(async move {
        send(
            addr,
            format!("GET http://{origin}/hold HTTP/1.1\r\nHost: x\r\n\r\n"),
        )
        .await
    });
    let request = wait_for_held(&proxy.holds).await;
    proxy
        .holds
        .decide(request.id, HoldDecision::Forward(request.bytes.clone()))
        .expect("held");
    let response = wait_for_held(&proxy.holds).await;
    proxy
        .holds
        .decide(response.id, HoldDecision::Drop)
        .expect("held");
    let got = client.await.expect("client");
    assert!(got.starts_with("HTTP/1.1 502"), "{got}");
    assert!(got.contains("the response was dropped in KRYPTON"));
    assert!(!got.ends_with("ok"));
}

#[tokio::test]
async fn responses_are_not_held_unless_asked() {
    let (origin, _seen) = origin(0).await;
    let proxy = start_proxy(Duration::from_secs(5)).await;
    let addr = proxy.addr;
    let client = tokio::spawn(async move {
        send(
            addr,
            format!("GET http://{origin}/hold HTTP/1.1\r\nHost: x\r\n\r\n"),
        )
        .await
    });
    let request = wait_for_held(&proxy.holds).await;
    proxy
        .holds
        .decide(request.id, HoldDecision::Forward(request.bytes.clone()))
        .expect("held");
    assert!(client.await.expect("client").ends_with("ok"));
    assert!(proxy.holds.pending().is_empty());
}
