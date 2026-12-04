use std::time::Duration;

use time::OffsetDateTime;

/// Raw bytes of one message as it crossed the proxy, possibly cut short.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedMessage {
    pub bytes: Vec<u8>,
    /// Total bytes seen, including any that were not kept.
    pub total_len: u64,
    pub truncated: bool,
}

/// Everything the proxy knows about one exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedExchange {
    pub started_at: OffsetDateTime,
    pub duration: Duration,
    pub method: String,
    /// Request target as the client sent it: an absolute URL, or the
    /// `host:port` authority for CONNECT.
    pub target: String,
    pub host: String,
    pub port: u16,
    /// HTTP version token from the request line.
    pub protocol: String,
    /// What was sent upstream.
    pub request: CapturedMessage,
    /// What the client originally sent, when a person edited the request
    /// before it was forwarded.
    pub original_request: Option<CapturedMessage>,
    pub response: Option<CapturedMessage>,
    pub status: Option<u16>,
    /// Set when the exchange did not complete normally.
    pub error: Option<String>,
    /// True for CONNECT tunnels, whose contents are not captured.
    pub tunnel: bool,
}

/// Receives finished exchanges. Called from a blocking thread, so
/// implementations may do synchronous I/O.
pub trait CaptureSink: Send + Sync + 'static {
    fn record(&self, exchange: CapturedExchange);
}

/// Accumulates bytes up to a limit while counting everything.
pub(crate) struct Capture {
    bytes: Vec<u8>,
    limit: usize,
    total: u64,
}

impl Capture {
    pub fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
            total: 0,
        }
    }

    pub fn push(&mut self, data: &[u8]) {
        self.total += data.len() as u64;
        let room = self.limit.saturating_sub(self.bytes.len());
        self.bytes.extend_from_slice(&data[..data.len().min(room)]);
    }

    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    pub fn finish(self) -> CapturedMessage {
        CapturedMessage {
            truncated: self.total > self.bytes.len() as u64,
            total_len: self.total,
            bytes: self.bytes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_truncates_but_counts_everything() {
        let mut c = Capture::new(4);
        c.push(b"abc");
        c.push(b"defg");
        let m = c.finish();
        assert_eq!(m.bytes, b"abcd");
        assert_eq!(m.total_len, 7);
        assert!(m.truncated);
    }
}
