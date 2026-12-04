//! The Inspector over stored messages (ADR 0009). The parsing itself is
//! in `krypton-codec`; this adds loading, redaction and auditing.

use krypton_codec::{Inspection, inspect};
use krypton_domain::{Actor, ExchangeId};
use time::OffsetDateTime;

use crate::service::{AppError, Krypton, MessagePart, Redaction};

impl Krypton {
    /// Reads one stored message into parts. Credential headers are
    /// redacted unless `redaction` reveals them, which is audited, so
    /// tokens in them are only decoded when revealed.
    pub fn inspect_exchange(
        &self,
        actor: &Actor,
        id: ExchangeId,
        part: MessagePart,
        redaction: Redaction,
    ) -> Result<Inspection, AppError> {
        let view = self
            .message(actor, id, part, redaction)?
            .ok_or_else(|| AppError::NotFound(format!("exchange {id} has no such message")))?;
        Ok(inspect(
            &String::from_utf8_lossy(&view.bytes),
            OffsetDateTime::now_utc(),
        ))
    }
}
