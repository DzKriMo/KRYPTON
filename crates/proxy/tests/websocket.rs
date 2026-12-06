//! WebSockets through the proxy, with an independent implementation
//! (tokio-tungstenite) on both ends so the frame code is checked against
//! someone else's.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use krypton_proxy::{
    CaptureSink, CapturedExchange, CapturedWsMessage, InterceptPolicy, Interceptor, Proxy,
    ProxyConfig, WebSocketRegistry, WsDirection,
};
use krypton_tls::CertificateAuthority;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::protocol::Role;

#[derive(Default)]
struct MemorySink {
    exchanges: Mutex<Vec<CapturedExchange>>,
    messages: Mutex<Vec<CapturedWsMessage>>,
}

impl CaptureSink for MemorySink {
    fn record(&self, exchange: CapturedExchange) {
        self.exchanges.lock().expect("lock").push(exchange);
    }

    fn record_ws(&self, message: CapturedWsMessage) {
        self.messages.lock().expect("lock").push(message);
    }
}

impl MemorySink {
    async fn messages(&self, count: usize) -> Vec<CapturedWsMessage> {
        for _ in 0..500 {
            if self.messages.lock().expect("lock").len() >= count {
                return self.messages.lock().expect("lock").clone();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "expected {count} messages, got {:?}",
            self.messages.lock().expect("lock")
        );
    }

    fn handshake(&self) -> CapturedExchange {
        self.exchanges.lock().expect("lock")[0].clone()
    }
}

/// A WebSocket server that echoes text and binary messages, pings once
/// after the first message, and reports the extensions header it saw and
/// every message it received.
async fn echo_server() -> (
    SocketAddr,
    oneshot::Receiver<Option<String>>,
    mpsc::UnboundedReceiver<Message>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (ext_tx, ext_rx) = oneshot::channel();
    let (msg_tx, msg_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut ext_tx = Some(ext_tx);
        let callback = |request: &Request, response: Response| {
            let ext = request
                .headers()
                .get("sec-websocket-extensions")
                .map(|v| v.to_str().unwrap_or_default().to_string());
            if let Some(tx) = ext_tx.take() {
                let _ = tx.send(ext);
            }
            Ok(response)
        };
        let mut ws = tokio_tungstenite::accept_hdr_async(tcp, callback)
            .await
            .expect("server handshake");
        let mut pinged = false;
        while let Some(Ok(message)) = ws.next().await {
            let _ = msg_tx.send(message.clone());
            match message {
                Message::Text(_) | Message::Binary(_) => {
                    ws.send(message).await.expect("echo");
                    if !pinged {
                        ws.send(Message::Ping(b"are you there".to_vec().into()))
                            .await
                            .expect("ping");
                        pinged = true;
                    }
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
    });
    (addr, ext_rx, msg_rx)
}

struct Harness {
    addr: SocketAddr,
    sink: Arc<MemorySink>,
    websockets: WebSocketRegistry,
    _stop: oneshot::Sender<()>,
}

struct InterceptAll;

impl InterceptPolicy for InterceptAll {
    fn should_intercept(&self, _host: &str, _port: u16) -> bool {
        true
    }
}

async fn start_proxy() -> Harness {
    start_proxy_with(false).await
}

async fn start_proxy_with(intercept: bool) -> Harness {
    let sink = Arc::new(MemorySink::default());
    let config = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        ..ProxyConfig::default()
    };
    let mut proxy = Proxy::bind(config, sink.clone()).await.expect("bind");
    if intercept {
        let ca = CertificateAuthority::generate().expect("ca");
        let interceptor = Interceptor::new(ca).expect("interceptor");
        proxy = proxy.with_interception(Arc::new(interceptor), Arc::new(InterceptAll));
    }
    let websockets = proxy.websockets();
    let addr = proxy.local_addr().expect("addr");
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(proxy.run(async {
        let _ = stopped.await;
    }));
    Harness {
        addr,
        sink,
        websockets,
        _stop: stop,
    }
}

/// Performs the upgrade through the proxy by hand (absolute-form request),
/// then hands the socket to tungstenite as an already-open client.
async fn connect(proxy: SocketAddr, origin: SocketAddr) -> WebSocketStream<TcpStream> {
    let mut tcp = TcpStream::connect(proxy).await.expect("connect");
    let request = format!(
        "GET http://{origin}/chat HTTP/1.1\r\nHost: {origin}\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n\r\n"
    );
    tcp.write_all(request.as_bytes()).await.expect("write");
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while !response.ends_with(b"\r\n\r\n") {
        tcp.read_exact(&mut byte).await.expect("read");
        response.push(byte[0]);
    }
    let response = String::from_utf8(response).expect("utf8");
    assert!(response.starts_with("HTTP/1.1 101"), "{response}");
    assert!(
        !response
            .to_ascii_lowercase()
            .contains("sec-websocket-extensions"),
        "the server must not have enabled compression: {response}"
    );
    WebSocketStream::from_raw_socket(tcp, Role::Client, None).await
}

#[tokio::test]
async fn messages_are_relayed_and_recorded_in_order() {
    let (origin, extensions, mut server_saw) = echo_server().await;
    let proxy = start_proxy().await;
    let mut ws = connect(proxy.addr, origin).await;

    ws.send(Message::Text("hello".into())).await.expect("send");
    let big = vec![7u8; 100_000];
    ws.send(Message::Binary(big.clone().into()))
        .await
        .expect("send");

    // Echoes and the server's ping arrive back through the proxy.
    let mut got = Vec::new();
    while got.len() < 3 {
        match ws.next().await.expect("open").expect("message") {
            Message::Text(t) => got.push(format!("text:{t}")),
            Message::Binary(b) => got.push(format!("binary:{}", b.len())),
            Message::Ping(p) => got.push(format!("ping:{}", String::from_utf8_lossy(&p))),
            _ => {}
        }
    }
    assert!(got.contains(&"text:hello".to_string()));
    assert!(got.contains(&"binary:100000".to_string()));
    assert!(got.contains(&"ping:are you there".to_string()));

    // Compression was never offered to the server.
    assert_eq!(extensions.await.expect("server saw handshake"), None);
    assert_eq!(
        server_saw.recv().await.expect("server got text"),
        Message::Text("hello".into())
    );

    ws.close(None).await.expect("close");
    let messages = proxy.sink.messages(7).await;
    let handshake = proxy.sink.handshake();
    assert_eq!(handshake.status, Some(101));
    assert!(
        String::from_utf8_lossy(&handshake.original_request.expect("original kept").bytes)
            .contains("permessage-deflate"),
        "the client's original request keeps the extension offer"
    );
    assert!(!String::from_utf8_lossy(&handshake.request.bytes).contains("permessage-deflate"));

    for (i, m) in messages.iter().enumerate() {
        assert_eq!(m.exchange, handshake.id);
        assert_eq!(m.seq as usize, i, "sequence numbers are consecutive");
    }
    let first = &messages[0];
    assert_eq!(
        (first.direction, first.opcode, first.payload.as_slice()),
        (WsDirection::ClientToServer, 1, b"hello".as_slice())
    );
    let binary = messages
        .iter()
        .find(|m| m.opcode == 2 && m.direction == WsDirection::ClientToServer)
        .expect("binary recorded");
    assert_eq!((binary.size, binary.payload.len()), (100_000, 100_000));
    assert!(
        binary.payload.iter().all(|&b| b == 7),
        "client payloads are unmasked"
    );
    assert!(
        messages
            .iter()
            .any(|m| m.opcode == 9 && m.direction == WsDirection::ServerToClient)
    );
    assert!(messages.iter().any(|m| m.opcode == 8), "close recorded");
}

#[tokio::test]
async fn people_can_send_into_a_live_connection() {
    let (origin, _extensions, mut server_saw) = echo_server().await;
    let proxy = start_proxy().await;
    let mut ws = connect(proxy.addr, origin).await;

    // Make sure the connection is registered before sending.
    ws.send(Message::Text("first".into())).await.expect("send");
    let _ = ws.next().await;
    let id = proxy.sink.handshake().id;
    assert!(proxy.websockets.is_open(id));

    proxy
        .websockets
        .send(id, b"{\"admin\":true}".to_vec(), false)
        .await
        .expect("inject");
    // The server gets it as a normal client message and echoes it.
    let mut seen = Vec::new();
    while seen.len() < 2 {
        if let Some(Message::Text(t)) = server_saw.recv().await {
            seen.push(t.to_string());
        }
    }
    assert_eq!(seen, ["first", "{\"admin\":true}"]);

    let messages = proxy.sink.messages(4).await;
    let injected = messages.iter().find(|m| m.injected).expect("recorded");
    assert_eq!(injected.payload, b"{\"admin\":true}");
    assert_eq!(injected.direction, WsDirection::ClientToServer);

    ws.close(None).await.expect("close");
    drop(ws);
    for _ in 0..200 {
        if !proxy.websockets.is_open(id) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        !proxy.websockets.is_open(id),
        "closed connections leave the registry"
    );
    assert!(
        proxy
            .websockets
            .send(id, b"late".to_vec(), false)
            .await
            .is_err()
    );
}

/// Browsers and most libraries reach `ws://` servers through a proxy with
/// CONNECT. When the tunnel is intercepted, the plain HTTP inside it is
/// relayed and recorded like any other request.
#[tokio::test]
async fn plain_websockets_inside_connect_tunnels_are_recorded() {
    let (origin, _extensions, mut server_saw) = echo_server().await;
    let proxy = start_proxy_with(true).await;

    let mut tcp = TcpStream::connect(proxy.addr).await.expect("connect");
    let connect = format!("CONNECT {origin} HTTP/1.1\r\nHost: {origin}\r\n\r\n");
    tcp.write_all(connect.as_bytes()).await.expect("write");
    let mut reply = Vec::new();
    let mut byte = [0u8; 1];
    while !reply.ends_with(b"\r\n\r\n") {
        tcp.read_exact(&mut byte).await.expect("read");
        reply.push(byte[0]);
    }
    assert!(reply.starts_with(b"HTTP/1.1 200"));

    let (mut ws, response) = tokio_tungstenite::client_async(format!("ws://{origin}/chat"), tcp)
        .await
        .expect("handshake through the tunnel");
    assert_eq!(response.status(), 101);
    ws.send(Message::Text("inside the tunnel".into()))
        .await
        .expect("send");
    assert_eq!(
        server_saw.recv().await.expect("server got it"),
        Message::Text("inside the tunnel".into())
    );

    let messages = proxy.sink.messages(1).await;
    let handshake = proxy.sink.handshake();
    assert_eq!(handshake.status, Some(101));
    assert_eq!(handshake.target, format!("http://{origin}/chat"));
    assert!(!handshake.tunnel);
    assert_eq!(messages[0].payload, b"inside the tunnel");
    assert_eq!(messages[0].exchange, handshake.id);
}

struct HoldEverything;

impl krypton_proxy::HoldPolicy for HoldEverything {
    fn should_hold(&self, _method: &str, _url: &str) -> bool {
        true
    }
}

async fn held(holds: &krypton_proxy::HoldController) -> krypton_proxy::HeldRequest {
    for _ in 0..500 {
        if let Some(first) = holds.pending().into_iter().next() {
            return first;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("nothing was held");
}

#[tokio::test]
async fn messages_can_be_held_edited_and_dropped() {
    use krypton_proxy::{HeldKind, HoldController, HoldDecision};

    let (origin, _extensions, mut server_saw) = echo_server().await;
    let sink = Arc::new(MemorySink::default());
    let config = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        ..ProxyConfig::default()
    };
    let holds = HoldController::new(Arc::new(HoldEverything), Duration::from_secs(10));
    let proxy = Proxy::bind(config, sink.clone())
        .await
        .expect("bind")
        .with_holds(holds.clone());
    let addr = proxy.local_addr().expect("addr");
    let (_stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(proxy.run(async {
        let _ = stopped.await;
    }));

    // Holding is off while the upgrade goes through, so the handshake is
    // not held; then messages are.
    let mut ws = connect(addr, origin).await;
    holds.set_enabled(true);
    holds.set_holds_websockets(true);

    ws.send(Message::Text("hello".into())).await.expect("send");
    let to_server = held(&holds).await;
    assert_eq!(to_server.kind, HeldKind::WebSocketToServer);
    assert_eq!(to_server.bytes, b"hello");
    assert!(to_server.url.ends_with("/chat"));
    holds.decide(to_server.id, HoldDecision::Forward(b"HELLO".to_vec()));
    assert_eq!(
        server_saw.recv().await.expect("server got it"),
        Message::Text("HELLO".into()),
        "the edit reached the server, masked as a client frame"
    );

    // The echo comes back held; drop it.
    let echo = held(&holds).await;
    assert_eq!(echo.kind, HeldKind::WebSocketToClient);
    assert_eq!(echo.bytes, b"HELLO");
    holds.decide(echo.id, HoldDecision::Drop);

    // The next message goes through unchanged both ways.
    ws.send(Message::Text("second".into())).await.expect("send");
    let next = held(&holds).await;
    holds.decide(next.id, HoldDecision::Forward(next.bytes.clone()));
    let back = held(&holds).await;
    holds.decide(back.id, HoldDecision::Forward(back.bytes.clone()));

    // The client sees the server's ping, which is never held, and the
    // second echo, but not the dropped one.
    let mut got = Vec::new();
    while !got.iter().any(|g: &String| g.starts_with("text:")) {
        match ws.next().await.expect("open").expect("message") {
            Message::Text(t) => got.push(format!("text:{t}")),
            Message::Ping(_) => got.push("ping".into()),
            _ => {}
        }
    }
    assert_eq!(got.last().map(String::as_str), Some("text:second"));
    assert!(!got.contains(&"text:HELLO".to_string()));

    // Messages are recorded after they are written, so wait for the
    // three text messages rather than for any three.
    let mut recorded = Vec::new();
    for _ in 0..500 {
        recorded = sink.messages.lock().expect("lock").clone();
        if recorded.iter().filter(|m| m.opcode == 1).count() >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let texts: Vec<_> = recorded
        .iter()
        .filter(|m| m.opcode == 1)
        .map(|m| {
            (
                m.direction,
                String::from_utf8_lossy(&m.payload).into_owned(),
            )
        })
        .collect();
    assert_eq!(
        texts[..3],
        [
            (WsDirection::ClientToServer, "HELLO".to_string()),
            (WsDirection::ClientToServer, "second".to_string()),
            (WsDirection::ServerToClient, "second".to_string()),
        ],
        "what was sent is recorded, and the dropped echo is not"
    );
}
