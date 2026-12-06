//! Hooks for match-and-replace rules (ADR 0011). The proxy decides when a
//! message can be rewritten and hands it over whole; what the rules are
//! and how they apply belongs to whoever implements [`Rewriter`].

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use krypton_http_model::{find_head_end, parse_chunk_size, remove_header};
use tokio::io::AsyncWrite;

/// Largest message body the proxy buffers to rewrite.
pub const MAX_REWRITE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RewriteDirection {
    Request,
    Response,
}

/// What a rewriter needs to see of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wants {
    Nothing,
    Head,
    /// The head and the whole body.
    HeadAndBody,
}

/// The outcome of applying rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rewritten {
    pub head: Vec<u8>,
    /// `None` when no body was given.
    pub body: Option<Vec<u8>>,
    /// Names of the rules that changed something, and notes such as rules
    /// that were skipped.
    pub applied: Vec<String>,
}

pub trait Rewriter: Send + Sync + 'static {
    /// True if any rule is enabled. While one is, intercepted HTTPS stays
    /// on HTTP/1.1, which is where rules apply.
    fn active(&self) -> bool;
    /// What the rules for this URL need to see.
    fn wants(&self, direction: RewriteDirection, url: &str) -> Wants;
    /// Applies the rules. `head` ends with its blank line. A `body` is
    /// given decoded from chunked framing and with a `Content-Length` head.
    fn rewrite(
        &self,
        direction: RewriteDirection,
        url: &str,
        head: &[u8],
        body: Option<&[u8]>,
    ) -> Rewritten;
}

/// Joins the data of a complete chunked body. `None` if it is malformed.
pub(crate) fn dechunk(mut body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = body.iter().position(|&b| b == b'\n')?;
        let size = usize::try_from(parse_chunk_size(&body[..=line_end]).ok()?).ok()?;
        body = &body[line_end + 1..];
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(body.get(..size)?);
        body = &body[size..];
        body = body
            .strip_prefix(b"\r\n")
            .or_else(|| body.strip_prefix(b"\n"))?;
    }
}

/// Removes `Transfer-Encoding` and sets `Content-Length` for a body that is
/// now sent whole.
pub(crate) fn with_length(head: &[u8], length: usize) -> Vec<u8> {
    let mut head = remove_header(head, "transfer-encoding").unwrap_or_else(|| head.to_vec());
    head = remove_header(&head, "content-length").unwrap_or(head);
    let crlf = head.windows(2).any(|w| w == b"\r\n");
    let blank = if crlf { 4 } else { 2 };
    let at = head.len().saturating_sub(blank.min(head.len()));
    let line = if crlf {
        format!("\r\nContent-Length: {length}")
    } else {
        format!("\nContent-Length: {length}")
    };
    let mut out = head[..at].to_vec();
    out.extend_from_slice(line.as_bytes());
    out.extend_from_slice(&head[at..]);
    out
}

/// Applies a rewriter to a whole message already in memory, such as a
/// request read in full. Returns the new message and what was applied.
pub(crate) fn rewrite_message(
    rewriter: &dyn Rewriter,
    direction: RewriteDirection,
    url: &str,
    message: &[u8],
    wants: Wants,
    chunked: bool,
) -> (Vec<u8>, Vec<String>) {
    let Some(head_end) = find_head_end(message) else {
        return (message.to_vec(), Vec::new());
    };
    let (head, raw_body) = message.split_at(head_end);
    let mut notes = Vec::new();
    let (head, body) = match wants {
        Wants::Nothing => return (message.to_vec(), Vec::new()),
        Wants::Head => (head.to_vec(), None),
        Wants::HeadAndBody if chunked => match dechunk(raw_body) {
            Some(body) => (with_length(head, body.len()), Some(body)),
            None => {
                notes.push("body rules skipped: malformed chunked body".to_string());
                (head.to_vec(), None)
            }
        },
        Wants::HeadAndBody => (head.to_vec(), Some(raw_body.to_vec())),
    };
    let result = rewriter.rewrite(direction, url, &head, body.as_deref());
    notes.extend(result.applied);
    let mut out = result.head;
    match result.body {
        Some(body) => out.extend_from_slice(&body),
        None => out.extend_from_slice(raw_body),
    }
    (out, notes)
}

/// Collects bytes and fails once more than `limit` arrive, so a body
/// buffered for rewriting cannot grow without bound.
pub(crate) struct CappedBuffer {
    pub bytes: Vec<u8>,
    limit: usize,
}

impl CappedBuffer {
    pub fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
        }
    }
}

impl AsyncWrite for CappedBuffer {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.bytes.len() + buf.len() > this.limit {
            return Poll::Ready(Err(io::Error::other(format!(
                "the body is larger than the {} MiB that can be rewritten",
                this.limit / 1024 / 1024
            ))));
        }
        this.bytes.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunked_bodies_join() {
        assert_eq!(
            dechunk(b"4\r\nWiki\r\n5;x=1\r\npedia\r\n0\r\n\r\n").as_deref(),
            Some(b"Wikipedia".as_slice())
        );
        assert_eq!(dechunk(b"4\r\nWi"), None);
        assert_eq!(dechunk(b"zz\r\n"), None);
    }

    #[test]
    fn heads_get_a_length_instead_of_chunking() {
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX: 1\r\n\r\n";
        assert_eq!(
            with_length(head, 9),
            b"HTTP/1.1 200 OK\r\nX: 1\r\nContent-Length: 9\r\n\r\n"
        );
        assert_eq!(
            with_length(b"POST / HTTP/1.1\nContent-Length: 3\n\n", 5),
            b"POST / HTTP/1.1\nContent-Length: 5\n\n"
        );
    }
}
