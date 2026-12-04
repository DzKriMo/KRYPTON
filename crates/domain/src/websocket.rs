use std::fmt;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::ExchangeId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsDirection {
    ClientToServer,
    ServerToClient,
}

impl WsDirection {
    pub fn as_str(&self) -> &'static str {
        match self {
            WsDirection::ClientToServer => "client_to_server",
            WsDirection::ServerToClient => "server_to_client",
        }
    }
}

impl fmt::Display for WsDirection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One WebSocket message, recorded against the handshake exchange that
/// opened its connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsMessage {
    pub exchange: ExchangeId,
    /// Order within the connection, across both directions.
    pub seq: u64,
    pub direction: WsDirection,
    pub opcode: u8,
    /// Unmasked payload, possibly cut short (see `truncated`).
    pub payload: Vec<u8>,
    pub size: u64,
    pub truncated: bool,
    /// Arrived compressed and is stored as received.
    pub compressed: bool,
    /// Sent by a person through KRYPTON rather than by the client.
    pub injected: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
}

impl WsMessage {
    /// Status code and reason of a close message that carries them.
    pub fn close_status(&self) -> Option<(u16, String)> {
        if self.opcode != 8 || self.payload.len() < 2 {
            return None;
        }
        let code = u16::from_be_bytes([self.payload[0], self.payload[1]]);
        Some((
            code,
            String::from_utf8_lossy(&self.payload[2..]).into_owned(),
        ))
    }

    pub fn kind(&self) -> &'static str {
        match self.opcode {
            1 => "text",
            2 => "binary",
            8 => "close",
            9 => "ping",
            10 => "pong",
            _ => "other",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(opcode: u8, payload: &[u8]) -> WsMessage {
        WsMessage {
            exchange: ExchangeId::new(),
            seq: 0,
            direction: WsDirection::ServerToClient,
            opcode,
            payload: payload.to_vec(),
            size: payload.len() as u64,
            truncated: false,
            compressed: false,
            injected: false,
            at: OffsetDateTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn close_messages_give_their_code_and_reason() {
        assert_eq!(
            message(8, b"\x03\xe8bye").close_status(),
            Some((1000, "bye".to_string()))
        );
        assert_eq!(message(8, b"").close_status(), None);
        assert_eq!(message(1, b"\x03\xe8").close_status(), None);
    }
}
