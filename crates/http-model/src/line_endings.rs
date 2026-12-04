use crate::find_head_end;

/// Returns a copy of `message` with bare LF line endings in the head
/// turned into CRLF. The body is left alone.
///
/// Requests typed into a text editor or produced by a model often use LF
/// only. Many servers reject that, so tools that accept typed requests
/// offer this fix. Messages captured from the wire never need it.
pub fn crlf_head(message: &[u8]) -> Vec<u8> {
    let head_len = find_head_end(message).unwrap_or(message.len());
    let (head, body) = message.split_at(head_len);
    let mut out = Vec::with_capacity(message.len() + 16);
    let mut previous = 0u8;
    for &b in head {
        if b == b'\n' && previous != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        previous = b;
    }
    out.extend_from_slice(body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixes_the_head_only() {
        assert_eq!(
            crlf_head(b"GET / HTTP/1.1\nHost: a\n\nline1\nline2"),
            b"GET / HTTP/1.1\r\nHost: a\r\n\r\nline1\nline2"
        );
    }

    #[test]
    fn leaves_crlf_alone() {
        let raw = b"GET / HTTP/1.1\r\nHost: a\r\n\r\nbody\n";
        assert_eq!(crlf_head(raw), raw);
    }

    #[test]
    fn handles_mixed_endings() {
        assert_eq!(
            crlf_head(b"GET / HTTP/1.1\r\nA: 1\nB: 2\r\n\n"),
            b"GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\n\r\n"
        );
    }
}
