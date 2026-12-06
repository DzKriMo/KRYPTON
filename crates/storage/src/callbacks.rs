//! Out-of-band callback settings and the probes waiting on them (ADR 0020).

use krypton_domain::{CallbackConfig, CallbackProbe, ExchangeId, Sighting};
use rusqlite::{OptionalExtension, params};

use crate::store::{Store, StoreError, from_ms, to_ms};

type Result<T> = std::result::Result<T, StoreError>;

const CONFIG_KEY: &str = "callbacks";
const CURSOR_KEY: &str = "callbacks.since";

fn json_error(e: serde_json::Error) -> StoreError {
    StoreError::Corrupt(format!("stored callback data: {e}"))
}

impl Store {
    pub fn callback_config(&self) -> Result<Option<CallbackConfig>> {
        self.setting(CONFIG_KEY)?
            .map(|text| serde_json::from_str(&text).map_err(json_error))
            .transpose()
    }

    /// Saves the settings, or removes them with `None`. A new server
    /// starts polling from the beginning.
    pub fn set_callback_config(&self, config: Option<&CallbackConfig>) -> Result<()> {
        match config {
            Some(config) => {
                let text = serde_json::to_string(config).map_err(json_error)?;
                self.set_setting(CONFIG_KEY, &text)?;
            }
            None => {
                self.lock()
                    .execute("DELETE FROM settings WHERE key = ?1", params![CONFIG_KEY])?;
            }
        }
        self.set_setting(CURSOR_KEY, "0")
    }

    /// The last interaction seen, by its sequence number on the server.
    pub fn callback_cursor(&self) -> Result<u64> {
        Ok(self
            .setting(CURSOR_KEY)?
            .and_then(|v| v.parse().ok())
            .unwrap_or(0))
    }

    pub fn set_callback_cursor(&self, seq: u64) -> Result<()> {
        self.set_setting(CURSOR_KEY, &seq.to_string())
    }

    pub fn add_callback_probe(&self, probe: &CallbackProbe) -> Result<()> {
        let sighting = serde_json::to_string(&probe.sighting).map_err(json_error)?;
        self.lock().execute(
            "INSERT INTO callback_probes (id, sighting, sent_ms) VALUES (?1, ?2, ?3)",
            params![probe.id, sighting, to_ms(probe.sent_at)],
        )?;
        Ok(())
    }

    pub fn callback_probe(&self, id: &str) -> Result<Option<CallbackProbe>> {
        let row: Option<(String, i64)> = self
            .lock()
            .query_row(
                "SELECT sighting, sent_ms FROM callback_probes WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        row.map(|(sighting, sent)| {
            Ok(CallbackProbe {
                id: id.to_string(),
                sighting: serde_json::from_str::<Sighting>(&sighting).map_err(json_error)?,
                sent_at: from_ms(sent)?,
            })
        })
        .transpose()
    }

    /// Points the probe's evidence at the exchange it was recorded as.
    pub fn set_callback_exchange(&self, id: &str, exchange: ExchangeId) -> Result<()> {
        let Some(mut probe) = self.callback_probe(id)? else {
            return Ok(());
        };
        for evidence in &mut probe.sighting.evidence {
            evidence.exchange.get_or_insert(exchange);
        }
        let sighting = serde_json::to_string(&probe.sighting).map_err(json_error)?;
        self.lock().execute(
            "UPDATE callback_probes SET sighting = ?2 WHERE id = ?1",
            params![id, sighting],
        )?;
        Ok(())
    }
}
