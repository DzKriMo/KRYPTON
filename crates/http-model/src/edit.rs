use crate::head::list_tokens;
use crate::{RequestHead, find_head_end, parse_request_head};

/// Whether a request asks to upgrade to the WebSocket protocol.
pub fn is_websocket_upgrade(head: &RequestHead) -> bool {
    list_tokens(&head.headers, "upgrade")
        .iter()
        .any(|t| t == "websocket")
}

/// Returns a copy of `message` without any header called `name`, or `None`
/// if there was none. Everything else, including the body, is kept byte
/// for byte.
pub fn remove_header(message: &[u8], name: &str) -> Option<Vec<u8>> {
    let head_len = find_head_end(message).unwrap_or(message.len());
    let mut out = Vec::with_capacity(message.len());
    let mut removed = false;
    for (index, line) in message[..head_len]
        .split_inclusive(|&b| b == b'\n')
        .enumerate()
    {
        let matches = index > 0
            && line.iter().position(|&b| b == b':').is_some_and(|c| {
                String::from_utf8_lossy(&line[..c])
                    .trim()
                    .eq_ignore_ascii_case(name)
            });
        if matches {
            removed = true;
        } else {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(&message[head_len..]);
    removed.then_some(out)
}

/// Returns a copy of `message` with its `Content-Length` set to the actual
/// body length, or `None` if there is nothing to fix.
///
/// Only messages with exactly one `Content-Length` header and no
/// `Transfer-Encoding` are changed. The rest of the message is kept byte
/// for byte, including the header's spelling and position. Callers apply
/// this on request, never silently: a mismatched length is sometimes the
/// point of a test.
pub fn fix_content_length(message: &[u8]) -> Option<Vec<u8>> {
    let head_len = find_head_end(message)?;
    let head = parse_request_head(&message[..head_len]).ok()??;
    let named = |name: &str| {
        head.headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name))
            .count()
    };
    if named("transfer-encoding") > 0 || named("content-length") != 1 {
        return None;
    }
    let body_len = message.len() - head_len;

    let mut out = Vec::with_capacity(message.len() + 8);
    let mut changed = false;
    for (index, line) in message[..head_len]
        .split_inclusive(|&b| b == b'\n')
        .enumerate()
    {
        let colon = line.iter().position(|&b| b == b':');
        let is_length = index > 0
            && colon.is_some_and(|c| {
                String::from_utf8_lossy(&line[..c])
                    .trim()
                    .eq_ignore_ascii_case("content-length")
            });
        match colon {
            Some(c) if is_length => {
                let ending: &[u8] = if line.ends_with(b"\r\n") {
                    b"\r\n"
                } else {
                    b"\n"
                };
                let current = String::from_utf8_lossy(&line[c + 1..]).trim().to_string();
                if current != body_len.to_string() {
                    changed = true;
                }
                out.extend_from_slice(&line[..=c]);
                out.extend_from_slice(format!(" {body_len}").as_bytes());
                out.extend_from_slice(ending);
            }
            _ => out.extend_from_slice(line),
        }
    }
    out.extend_from_slice(&message[head_len..]);
    changed.then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spots_websocket_upgrades() {
        let ws = parse_request_head(
            b"GET /ws HTTP/1.1\r\nUpgrade: WebSocket\r\nConnection: Upgrade\r\n\r\n",
        )
        .expect("valid")
        .expect("complete");
        assert!(is_websocket_upgrade(&ws));
        let h2c = parse_request_head(b"GET / HTTP/1.1\r\nUpgrade: h2c\r\n\r\n")
            .expect("valid")
            .expect("complete");
        assert!(!is_websocket_upgrade(&h2c));
    }

    #[test]
    fn removes_only_the_named_header() {
        let raw = b"GET /ws HTTP/1.1\r\nHost: a\r\nSec-WebSocket-Extensions: permessage-deflate\r\nX: y\r\n\r\nbody: x";
        assert_eq!(
            remove_header(raw, "sec-websocket-extensions").expect("removed"),
            b"GET /ws HTTP/1.1\r\nHost: a\r\nX: y\r\n\r\nbody: x"
        );
        assert_eq!(remove_header(raw, "cookie"), None);
        // A header name that only appears in the body is not touched.
        assert_eq!(remove_header(raw, "body"), None);
    }

    #[test]
    fn updates_a_stale_length() {
        let fixed =
            fix_content_length(b"POST / HTTP/1.1\r\nHost: a\r\ncontent-length: 3\r\n\r\nhello")
                .expect("changed");
        assert_eq!(
            fixed,
            b"POST / HTTP/1.1\r\nHost: a\r\ncontent-length: 5\r\n\r\nhello"
        );
    }

    #[test]
    fn leaves_correct_or_unsuitable_messages_alone() {
        assert_eq!(
            fix_content_length(b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\nhi"),
            None
        );
        assert_eq!(fix_content_length(b"GET / HTTP/1.1\r\n\r\n"), None);
        assert_eq!(
            fix_content_length(
                b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n0\r\n\r\n"
            ),
            None
        );
        assert_eq!(
            fix_content_length(
                b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nab"
            ),
            None
        );
        assert_eq!(fix_content_length(b"not a request"), None);
    }
}
