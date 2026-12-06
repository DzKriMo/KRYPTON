//! The HTTP side: records any request with an id in it, and answers
//! `GET /interactions?since=N` for a client that has the token.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tracing::debug;

use crate::{Kind, Log, same_secret};

/// The most of a request head the server reads.
const MAX_HEAD: usize = 16 * 1024;
/// How long a client has to send its request head.
const READ_TIMEOUT: Duration = Duration::from_secs(10);
/// The most interactions one poll returns.
const PAGE: usize = 500;

/// Accepts connections until the listener fails. Plain HTTP only; put a
/// TLS terminating proxy in front for HTTPS.
pub async fn serve_http(listener: TcpListener, log: Arc<Log>, token: Arc<str>) {
    loop {
        let Ok((stream, remote)) = listener.accept().await else {
            continue;
        };
        let (log, token) = (Arc::clone(&log), Arc::clone(&token));
        tokio::spawn(async move {
            if let Err(e) = handle(stream, &remote.to_string(), &log, &token).await {
                debug!(%remote, "callback connection: {e}");
            }
        });
    }
}

async fn handle(
    mut stream: TcpStream,
    remote: &str,
    log: &Log,
    token: &str,
) -> std::io::Result<()> {
    let head = match timeout(READ_TIMEOUT, read_head(&mut stream)).await {
        Ok(head) => head?,
        Err(_) => return Ok(()),
    };
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut words = text.split_whitespace();
    let (method, target) = (words.next().unwrap_or(""), words.next().unwrap_or("/"));
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    let reply = if method == "GET" && path == "/interactions" {
        if authorized(&text, token) {
            let since = query
                .split('&')
                .find_map(|p| p.strip_prefix("since="))
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let body = serde_json::to_string(&log.since(since, PAGE)).unwrap_or_default();
            response("200 OK", "application/json", &body)
        } else {
            response("401 Unauthorized", "text/plain", "token required\n")
        }
    } else {
        log.record(Kind::Http, remote, &text, &text);
        response("200 OK", "text/plain", "")
    };
    stream.write_all(reply.as_bytes()).await?;
    stream.shutdown().await
}

/// Reads until the end of the head or [`MAX_HEAD`] bytes.
async fn read_head(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::new();
    let mut buf = [0u8; 2048];
    while head.len() < MAX_HEAD {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        head.extend_from_slice(&buf[..n]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") || head.windows(2).any(|w| w == b"\n\n") {
            break;
        }
    }
    Ok(head)
}

fn authorized(head: &str, token: &str) -> bool {
    head.lines().any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.trim().eq_ignore_ascii_case("authorization")
                && value
                    .trim()
                    .strip_prefix("Bearer ")
                    .is_some_and(|given| same_secret(given.trim(), token))
        })
    })
}

fn response(status: &str, media: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: {media}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Interaction, new_id};

    async fn exchange(port: u16, request: String) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect");
        stream.write_all(request.as_bytes()).await.expect("write");
        let mut out = String::new();
        stream.read_to_string(&mut out).await.expect("read");
        out
    }

    #[tokio::test]
    async fn requests_are_recorded_and_polled_with_the_token() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let log = Arc::new(Log::new());
        tokio::spawn(serve_http(listener, Arc::clone(&log), "s3cret".into()));

        let id = new_id();
        let hit = exchange(port, format!("GET /{id} HTTP/1.1\r\nHost: x\r\n\r\n")).await;
        assert!(hit.starts_with("HTTP/1.1 200"));

        let denied = exchange(
            port,
            "GET /interactions HTTP/1.1\r\nAuthorization: Bearer wrong\r\n\r\n".into(),
        )
        .await;
        assert!(denied.starts_with("HTTP/1.1 401"));

        let polled = exchange(
            port,
            "GET /interactions?since=0 HTTP/1.1\r\nAuthorization: Bearer s3cret\r\n\r\n".into(),
        )
        .await;
        let body = polled.split("\r\n\r\n").nth(1).expect("body");
        let list: Vec<Interaction> = serde_json::from_str(body).expect("json");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, id);
        assert_eq!(list[0].kind, Kind::Http);
        assert!(list[0].detail.contains(&format!("GET /{id}")));
    }
}
