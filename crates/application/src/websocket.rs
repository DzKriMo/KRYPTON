//! Reading recorded WebSocket messages and sending new ones into live
//! connections (ADR 0006).

use krypton_domain::{Actor, AuditEvent, AuditOutcome, ExchangeId, WsMessage};
use krypton_proxy::WebSocketRegistry;

use crate::service::{AppError, Krypton};

/// Largest page of messages returned at once.
const MAX_MESSAGES: u32 = 500;

impl Krypton {
    /// Messages of the connection opened by handshake `id`, in order.
    pub fn websocket_messages(
        &self,
        id: ExchangeId,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<WsMessage>, AppError> {
        self.exchange(id)?;
        Ok(self
            .store()
            .ws_messages(id, limit.clamp(1, MAX_MESSAGES), offset)?)
    }

    pub fn websocket_message_count(&self, id: ExchangeId) -> Result<u64, AppError> {
        Ok(self.store().ws_message_count(id)?)
    }

    /// Sends a message to the server on the live connection opened by
    /// handshake `id`. The handshake must be in scope, MCP clients need
    /// the project's MCP send policy, and the attempt is audited either way.
    pub async fn send_websocket_message(
        &self,
        actor: &Actor,
        websockets: &WebSocketRegistry,
        id: ExchangeId,
        payload: Vec<u8>,
        binary: bool,
    ) -> Result<(), AppError> {
        let record = self.exchange(id)?;
        if record.status_code != Some(101) {
            return Err(AppError::Invalid(format!(
                "exchange {id} is not a WebSocket handshake"
            )));
        }
        let action = "websocket.send";
        self.check_send(actor, action, &record.url)?;

        let size = payload.len();
        let kind = if binary { "binary" } else { "text" };
        match websockets.send(id.as_uuid(), payload, binary).await {
            Ok(()) => self.audit(
                AuditEvent::now(actor, action, AuditOutcome::Allowed)
                    .with_target(record.url)
                    .with_detail(format!("{kind} message, {size} bytes")),
            ),
            Err(reason) => {
                self.audit(
                    AuditEvent::now(actor, action, AuditOutcome::Failed)
                        .with_target(record.url)
                        .with_detail(reason.clone()),
                )?;
                Err(AppError::Invalid(reason))
            }
        }
    }
}
