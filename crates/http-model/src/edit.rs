use crate::{find_head_end, parse_request_head};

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
