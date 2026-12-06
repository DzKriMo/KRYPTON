use std::sync::Arc;

use krypton_domain::{ExchangeId, ExchangeRecord, Source, WsDirection, WsMessage};
use krypton_proxy::{
    CaptureSink, CapturedExchange, CapturedWsMessage, WsDirection as ProxyDirection,
};
use krypton_storage::{Store, StoreError};
use tracing::{debug, error};

use crate::plugins::PluginHost;
use crate::scanner;
use crate::sitemap::{self, ExchangeView};

/// Stores proxy captures, marking each one in or out of scope using the
/// policy that is current when the exchange finishes.
pub struct ProxyRecorder {
    store: Arc<Store>,
    plugins: Arc<PluginHost>,
    source: Source,
}

impl ProxyRecorder {
    pub(crate) fn new(store: Arc<Store>, plugins: Arc<PluginHost>, source: Source) -> Self {
        Self {
            store,
            plugins,
            source,
        }
    }

    fn store_exchange(&self, ex: CapturedExchange) -> Result<ExchangeRecord, StoreError> {
        // A tunnel target is a bare authority; treat it as HTTPS, which is
        // what CONNECT is used for in practice.
        let scope_url = if ex.tunnel {
            format!("https://{}:{}/", ex.host, ex.port)
        } else {
            ex.target.clone()
        };
        let in_scope = self
            .store
            .scope_policy()?
            .evaluate_url(&scope_url)
            .is_ok_and(|d| d.is_in_scope());

        let request_blob = self.store.put_blob(&ex.request.bytes)?;
        let original_request_blob = ex
            .original_request
            .as_ref()
            .map(|r| self.store.put_blob(&r.bytes))
            .transpose()?;
        let response_blob = ex
            .response
            .as_ref()
            .map(|r| self.store.put_blob(&r.bytes))
            .transpose()?;
        let original_response_blob = ex
            .original_response
            .as_ref()
            .map(|r| self.store.put_blob(&r.bytes))
            .transpose()?;

        let record = ExchangeRecord {
            id: ExchangeId::from_uuid(ex.id),
            source: self.source,
            method: ex.method,
            url: ex.target,
            host: ex.host,
            port: ex.port,
            protocol: ex.protocol,
            request_blob,
            request_size: ex.request.total_len,
            request_truncated: ex.request.truncated,
            original_request_blob,
            original_request_size: ex.original_request.as_ref().map(|r| r.total_len),
            response_blob,
            response_size: ex.response.as_ref().map(|r| r.total_len),
            response_truncated: ex.response.as_ref().is_some_and(|r| r.truncated),
            original_response_blob,
            original_response_size: ex.original_response.as_ref().map(|r| r.total_len),
            rewrites: ex.rewrites,
            job: None,
            status_code: ex.status,
            started_at: ex.started_at,
            duration_ms: Some(u64::try_from(ex.duration.as_millis()).unwrap_or(u64::MAX)),
            in_scope,
            error: ex.error,
            parent: None,
        };
        self.store.insert_exchange(&record)?;
        let view = ExchangeView {
            exchange: record.id,
            method: &record.method,
            url: &record.url,
            at: record.started_at,
            status: record.status_code,
            request: &ex.request.bytes,
            response: ex.response.as_ref().map(|r| r.bytes.as_slice()),
        };
        sitemap::index(&self.store, &view);
        if in_scope {
            scanner::passive(&self.store, &self.plugins, &view);
        }
        Ok(record)
    }
}

impl CaptureSink for ProxyRecorder {
    fn record_ws(&self, message: CapturedWsMessage) {
        let message = WsMessage {
            exchange: ExchangeId::from_uuid(message.exchange),
            seq: message.seq,
            direction: match message.direction {
                ProxyDirection::ClientToServer => WsDirection::ClientToServer,
                ProxyDirection::ServerToClient => WsDirection::ServerToClient,
            },
            opcode: message.opcode,
            payload: message.payload,
            size: message.size,
            truncated: message.truncated,
            compressed: message.compressed,
            injected: message.injected,
            at: message.at,
        };
        if let Err(e) = self.store.insert_ws_message(&message) {
            error!("could not store WebSocket message: {e}");
        }
    }

    fn record(&self, exchange: CapturedExchange) {
        match self.store_exchange(exchange) {
            Ok(r) => debug!(
                id = %r.id,
                method = %r.method,
                url = %r.url,
                status = ?r.status_code,
                in_scope = r.in_scope,
                "captured"
            ),
            Err(e) => error!("could not store captured exchange: {e}"),
        }
    }
}
