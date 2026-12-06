use std::time::Duration;

use time::OffsetDateTime;
use uuid::Uuid;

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
    /// Assigned by the proxy so later records, such as WebSocket messages,
    /// can refer to this exchange.
    pub id: Uuid,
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
    /// What the server sent, when match-and-replace rules changed the
    /// response before the client got it.
    pub original_response: Option<CapturedMessage>,
    /// Match-and-replace rules that changed this exchange, and notes about
    /// rules that could not apply.
    pub rewrites: Vec<String>,
    pub status: Option<u16>,
    /// Set when the exchange did not complete normally.
    pub error: Option<String>,
    /// True for CONNECT tunnels, whose contents are not captured.
    pub tunnel: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsDirection {
    ClientToServer,
    ServerToClient,
}

/// One WebSocket message, joined from its frames.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedWsMessage {
    /// The handshake exchange that opened the connection.
    pub exchange: Uuid,
    /// Order within the connection, across both directions.
    pub seq: u64,
    pub direction: WsDirection,
    /// 1 text, 2 binary, 8 close, 9 ping, 10 pong, or another opcode as
    /// received.
    pub opcode: u8,
    /// The unmasked payload, up to the record limit.
    pub payload: Vec<u8>,
    /// Full payload size.
    pub size: u64,
    pub truncated: bool,
    /// The message arrived compressed (RSV1 set) and is stored as received.
    pub compressed: bool,
    /// Sent by a person through KRYPTON rather than by the client.
    pub injected: bool,
    pub at: OffsetDateTime,
}

/// Receives finished exchanges and WebSocket messages. Called from a
/// blocking thread, so implementations may do synchronous I/O.
pub trait CaptureSink: Send + Sync + 'static {
    fn record(&self, exchange: CapturedExchange);

    /// Receives WebSocket messages. Sinks that do not keep them can leave
    /// the default, which drops them.
    fn record_ws(&self, message: CapturedWsMessage) {
        let _ = message;
    }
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

    /// Adds what `other` saw, counting the bytes it did not keep.
    pub fn append(&mut self, other: &Capture) {
        let room = self.limit.saturating_sub(self.bytes.len());
        self.bytes
            .extend_from_slice(&other.bytes[..other.bytes.len().min(room)]);
        self.total += other.total;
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
