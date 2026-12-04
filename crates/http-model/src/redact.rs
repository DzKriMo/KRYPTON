use crate::find_head_end;

/// Replacement text for redacted header values.
pub const REDACTED: &str = "[redacted]";

/// Returns a copy of a raw message with the values of the named headers
/// replaced by [`REDACTED`], plus the number of headers changed.
///
/// Only the head is touched. Everything else, including header order,
/// spelling, line endings and the body, is kept byte for byte. If no
/// complete head is found the whole input is treated as the head.
pub fn redact_headers(message: &[u8], names: &[&str]) -> (Vec<u8>, usize) {
    let head_len = find_head_end(message).unwrap_or(message.len());
    let (head, body) = message.split_at(head_len);
    let mut out = Vec::with_capacity(message.len());
    let mut count = 0;

    for (index, line) in head.split_inclusive(|&b| b == b'\n').enumerate() {
        let colon = line.iter().position(|&b| b == b':');
        let sensitive = index > 0
            && colon.is_some_and(|c| {
                let name = String::from_utf8_lossy(&line[..c]);
                names.iter().any(|n| n.eq_ignore_ascii_case(name.trim()))
            });
        match colon {
            Some(c) if sensitive => {
                let ending: &[u8] = if line.ends_with(b"\r\n") {
                    b"\r\n"
                } else if line.ends_with(b"\n") {
                    b"\n"
                } else {
                    b""
                };
                out.extend_from_slice(&line[..=c]);
                out.push(b' ');
                out.extend_from_slice(REDACTED.as_bytes());
                out.extend_from_slice(ending);
                count += 1;
            }
            _ => out.extend_from_slice(line),
        }
    }
    out.extend_from_slice(body);
    (out, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_named_headers_only() {
        let raw = b"GET / HTTP/1.1\r\nHost: a\r\nCookie: s=1\r\nauthorization: Bearer x\r\n\r\nCookie: in body";
        let (out, n) = redact_headers(raw, &["cookie", "Authorization"]);
        assert_eq!(n, 2);
        assert_eq!(
            out,
            b"GET / HTTP/1.1\r\nHost: a\r\nCookie: [redacted]\r\nauthorization: [redacted]\r\n\r\nCookie: in body"
        );
    }

    #[test]
    fn request_line_is_never_treated_as_a_header() {
        let raw = b"Cookie: / HTTP/1.1\r\n\r\n";
        let (out, n) = redact_headers(raw, &["cookie"]);
        assert_eq!(n, 0);
        assert_eq!(out, raw);
    }

    #[test]
    fn keeps_lf_line_endings() {
        let (out, n) = redact_headers(b"HTTP/1.1 200 OK\nSet-Cookie: a=b\n\n", &["set-cookie"]);
        assert_eq!(n, 1);
        assert_eq!(out, b"HTTP/1.1 200 OK\nSet-Cookie: [redacted]\n\n");
    }
}
