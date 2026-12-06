//! Installed plugins (ADR 0026). The files live in the project folder;
//! this keeps what was installed, its hash and whether it is on.

use rusqlite::params;
use serde::Serialize;
use time::OffsetDateTime;

use crate::store::{Store, StoreError, from_ms, to_ms};

type Result<T> = std::result::Result<T, StoreError>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PluginRow {
    pub id: String,
    /// The manifest as installed, in JSON.
    pub manifest: String,
    /// SHA-256 of `plugin.wasm` when installed, in hex.
    pub sha256: String,
    pub enabled: bool,
    pub installed_by: String,
    #[serde(with = "time::serde::rfc3339")]
    pub installed_at: OffsetDateTime,
}

impl Store {
    /// Adds or replaces a plugin.
    pub fn save_plugin(&self, row: &PluginRow) -> Result<()> {
        self.lock().execute(
            "INSERT INTO plugins (id, manifest, sha256, enabled, installed_by, installed_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (id) DO UPDATE SET manifest = excluded.manifest,
                sha256 = excluded.sha256, enabled = excluded.enabled,
                installed_by = excluded.installed_by, installed_ms = excluded.installed_ms",
            params![
                row.id,
                row.manifest,
                row.sha256,
                row.enabled,
                row.installed_by,
                to_ms(row.installed_at)
            ],
        )?;
        Ok(())
    }

    pub fn plugins(&self) -> Result<Vec<PluginRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, manifest, sha256, enabled, installed_by, installed_ms
             FROM plugins ORDER BY id",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, bool>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|(id, manifest, sha256, enabled, installed_by, ms)| {
                Ok(PluginRow {
                    id,
                    manifest,
                    sha256,
                    enabled,
                    installed_by,
                    installed_at: from_ms(ms)?,
                })
            })
            .collect()
    }

    /// Returns whether a plugin with this id was there.
    pub fn set_plugin_enabled(&self, id: &str, enabled: bool) -> Result<bool> {
        Ok(self.lock().execute(
            "UPDATE plugins SET enabled = ?2 WHERE id = ?1",
            params![id, enabled],
        )? == 1)
    }

    pub fn remove_plugin(&self, id: &str) -> Result<bool> {
        Ok(self
            .lock()
            .execute("DELETE FROM plugins WHERE id = ?1", params![id])?
            == 1)
    }
}
