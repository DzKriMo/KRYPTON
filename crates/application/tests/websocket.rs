use std::net::SocketAddr;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use krypton_application::{AppError, Krypton, McpSendPolicy, WebSocketRegistry};
use krypton_domain::{Actor, AuditOutcome, ExchangeId, TrafficQuery, WsDirection};
use krypton_proxy::{Proxy, ProxyConfig};
use krypton_scope::{HostMatcher, ScopeRule};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::Role;

struct Setup {
    _dir: tempfile::TempDir,
    app: Krypton,
    websockets: WebSocketRegistry,
    server_saw: mpsc::UnboundedReceiver<String>,
    client: WebSocketStream<TcpStream>,
    _stop: oneshot::Sender<()>,
}

/// A project scoped to 127.0.0.1, a proxy recording into it, a WebSocket
/// echo server, and a client connected through the proxy.
async fn setup() -> Setup {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "ws", &Actor::Cli).expect("init");
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::network("127.0.0.1").expect("ip")),
    )
    .expect("scope");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let origin: SocketAddr = listener.local_addr().expect("addr");
    let (saw_tx, server_saw) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut ws = tokio_tungstenite::accept_async(tcp)
            .await
            .expect("handshake");
        while let Some(Ok(message)) = ws.next().await {
            if let Message::Text(text) = &message {
                let _ = saw_tx.send(text.to_string());
                let _ = ws.send(message).await;
            }
        }
    });

    let config = ProxyConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        ..ProxyConfig::default()
    };
    let proxy = Proxy::bind(config, app.capture_sink()).await.expect("bind");
    let websockets = proxy.websockets();
    let proxy_addr = proxy.local_addr().expect("addr");
    let (stop, stopped) = oneshot::channel::<()>();
    tokio::spawn(proxy.run(async {
        let _ = stopped.await;
    }));

    let mut tcp = TcpStream::connect(proxy_addr).await.expect("connect");
    let request = format!(
        "GET http://{origin}/live HTTP/1.1\r\nHost: {origin}\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    tcp.write_all(request.as_bytes()).await.expect("write");
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        tcp.read_exact(&mut byte).await.expect("read");
        head.push(byte[0]);
    }
    let client = WebSocketStream::from_raw_socket(tcp, Role::Client, None).await;
    Setup {
        _dir: dir,
        app,
        websockets,
        server_saw,
        client,
        _stop: stop,
    }
}

async fn handshake_id(app: &Krypton) -> ExchangeId {
    for _ in 0..200 {
        if let Some(r) = app
            .search_traffic(&TrafficQuery::default())
            .expect("search")
            .into_iter()
            .next()
        {
            return r.id;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("handshake not recorded");
}

#[tokio::test]
async fn messages_are_stored_and_people_can_send_audited_messages() {
    let mut s = setup().await;
    s.client
        .send(Message::Text("from client".into()))
        .await
        .expect("send");
    assert_eq!(s.server_saw.recv().await.as_deref(), Some("from client"));
    let _echo = s.client.next().await;
    let id = handshake_id(&s.app).await;

    s.app
        .send_websocket_message(
            &Actor::Desktop,
            &s.websockets,
            id,
            b"from KRYPTON".to_vec(),
            false,
        )
        .await
        .expect("send");
    assert_eq!(s.server_saw.recv().await.as_deref(), Some("from KRYPTON"));
    let last = s.app.audit_log(1, 0).expect("audit").remove(0);
    assert_eq!(
        (last.action.as_str(), last.outcome),
        ("websocket.send", AuditOutcome::Allowed)
    );

    let mut messages = Vec::new();
    for _ in 0..200 {
        messages = s.app.websocket_messages(id, 50, 0).expect("messages");
        if messages.len() >= 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let texts: Vec<_> = messages
        .iter()
        .map(|m| {
            (
                m.direction,
                m.injected,
                String::from_utf8_lossy(&m.payload).into_owned(),
            )
        })
        .collect();
    assert!(texts.contains(&(WsDirection::ClientToServer, false, "from client".into())));
    assert!(texts.contains(&(WsDirection::ServerToClient, false, "from client".into())));
    assert!(texts.contains(&(WsDirection::ClientToServer, true, "from KRYPTON".into())));
    assert_eq!(
        s.app.websocket_message_count(id).expect("count"),
        messages.len() as u64
    );
}

#[tokio::test]
async fn mcp_clients_and_out_of_scope_connections_are_refused() {
    let mut s = setup().await;
    s.client
        .send(Message::Text("hi".into()))
        .await
        .expect("send");
    let _ = s.server_saw.recv().await;
    let id = handshake_id(&s.app).await;

    let mcp = Actor::Mcp(Some("agent".into()));
    let refused = s
        .app
        .send_websocket_message(&mcp, &s.websockets, id, b"x".to_vec(), false)
        .await;
    assert!(matches!(refused, Err(AppError::NotPermitted(_))));

    s.app
        .set_mcp_send_policy(&Actor::Cli, McpSendPolicy::InScope)
        .expect("allow");
    s.app
        .send_websocket_message(&mcp, &s.websockets, id, b"allowed now".to_vec(), false)
        .await
        .expect("send");
    assert_eq!(s.server_saw.recv().await.as_deref(), Some("allowed now"));

    let rule = s.app.scope().expect("scope").rules()[0].id;
    s.app.remove_scope_rule(&Actor::Cli, rule).expect("remove");
    let outside = s
        .app
        .send_websocket_message(&Actor::Desktop, &s.websockets, id, b"x".to_vec(), false)
        .await;
    assert!(matches!(outside, Err(AppError::OutOfScope(_))));
    assert_eq!(
        s.app.audit_log(1, 0).expect("audit")[0].outcome,
        AuditOutcome::Denied
    );
}
