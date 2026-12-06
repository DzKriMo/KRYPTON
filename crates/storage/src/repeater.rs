//! Repeater tabs, collections, their send history and project variables
//! (ADR 0008).

use krypton_domain::{ExchangeId, RepeaterCollection, RepeaterTab, Variable};
use rusqlite::{OptionalExtension, Row, params};
use uuid::Uuid;

use crate::store::{Store, StoreError, from_ms, to_ms};

type Result<T> = std::result::Result<T, StoreError>;

const TAB_COLUMNS: &str = "id, collection_id, name, target, request, raw, use_variables,
    parent_id, open, position, updated_ms, role";

fn parse_uuid(text: &str, what: &str) -> Result<Uuid> {
    text.parse()
        .map_err(|_| StoreError::Corrupt(format!("{what} `{text}`")))
}

struct RawTab {
    id: String,
    collection: Option<String>,
    name: String,
    target: String,
    request: String,
    raw: bool,
    use_variables: bool,
    parent: Option<String>,
    open: bool,
    position: u32,
    updated_ms: i64,
    role: Option<String>,
}

impl RawTab {
    fn from_row(r: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: r.get(0)?,
            collection: r.get(1)?,
            name: r.get(2)?,
            target: r.get(3)?,
            request: r.get(4)?,
            raw: r.get(5)?,
            use_variables: r.get(6)?,
            parent: r.get(7)?,
            open: r.get(8)?,
            position: r.get(9)?,
            updated_ms: r.get(10)?,
            role: r.get(11)?,
        })
    }

    fn into_tab(self) -> Result<RepeaterTab> {
        Ok(RepeaterTab {
            id: parse_uuid(&self.id, "tab id")?,
            collection: self
                .collection
                .as_deref()
                .map(|c| parse_uuid(c, "collection id"))
                .transpose()?,
            name: self.name,
            target: self.target,
            request: self.request,
            raw: self.raw,
            use_variables: self.use_variables,
            parent: self
                .parent
                .as_deref()
                .map(|p| parse_uuid(p, "exchange id").map(ExchangeId::from_uuid))
                .transpose()?,
            open: self.open,
            position: self.position,
            updated_at: from_ms(self.updated_ms)?,
            role: self.role,
        })
    }
}

impl Store {
    // Collections ---------------------------------------------------------

    pub fn repeater_collections(&self) -> Result<Vec<RepeaterCollection>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, name, position FROM repeater_collections ORDER BY position, name",
        )?;
        stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, u32>(2)?,
            ))
        })?
        .map(|row| {
            let (id, name, position) = row?;
            Ok(RepeaterCollection {
                id: parse_uuid(&id, "collection id")?,
                name,
                position,
            })
        })
        .collect()
    }

    /// Adds a collection at the end of the list.
    pub fn insert_repeater_collection(&self, id: Uuid, name: &str) -> Result<()> {
        self.lock().execute(
            "INSERT INTO repeater_collections (id, name, position)
             VALUES (?1, ?2, (SELECT COALESCE(MAX(position) + 1, 0) FROM repeater_collections))",
            params![id.to_string(), name],
        )?;
        Ok(())
    }

    /// Returns false if there is no such collection.
    pub fn rename_repeater_collection(&self, id: Uuid, name: &str) -> Result<bool> {
        Ok(self.lock().execute(
            "UPDATE repeater_collections SET name = ?2 WHERE id = ?1",
            params![id.to_string(), name],
        )? > 0)
    }

    /// Deletes a collection and its closed tabs. Its open tabs stay open,
    /// outside any collection. Returns false if there is no such
    /// collection.
    pub fn delete_repeater_collection(&self, id: Uuid) -> Result<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM repeater_tabs WHERE collection_id = ?1 AND open = 0",
            params![id.to_string()],
        )?;
        tx.execute(
            "UPDATE repeater_tabs SET collection_id = NULL WHERE collection_id = ?1",
            params![id.to_string()],
        )?;
        let deleted = tx.execute(
            "DELETE FROM repeater_collections WHERE id = ?1",
            params![id.to_string()],
        )?;
        tx.commit()?;
        Ok(deleted > 0)
    }

    // Tabs ----------------------------------------------------------------

    /// Every tab, open or saved, in position order.
    pub fn repeater_tabs(&self) -> Result<Vec<RepeaterTab>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT {TAB_COLUMNS} FROM repeater_tabs ORDER BY position, updated_ms"
        ))?;
        stmt.query_map([], RawTab::from_row)?
            .collect::<std::result::Result<Vec<_>, _>>()?
            .into_iter()
            .map(RawTab::into_tab)
            .collect()
    }

    pub fn repeater_tab(&self, id: Uuid) -> Result<Option<RepeaterTab>> {
        self.lock()
            .query_row(
                &format!("SELECT {TAB_COLUMNS} FROM repeater_tabs WHERE id = ?1"),
                params![id.to_string()],
                RawTab::from_row,
            )
            .optional()?
            .map(RawTab::into_tab)
            .transpose()
    }

    /// Position after every existing tab.
    pub fn next_repeater_position(&self) -> Result<u32> {
        Ok(self.lock().query_row(
            "SELECT COALESCE(MAX(position) + 1, 0) FROM repeater_tabs",
            [],
            |r| r.get(0),
        )?)
    }

    /// Inserts or updates a tab. Its send history is kept.
    pub fn save_repeater_tab(&self, tab: &RepeaterTab) -> Result<()> {
        self.lock().execute(
            "INSERT INTO repeater_tabs (id, collection_id, name, target, request, raw,
                use_variables, parent_id, open, position, updated_ms, role)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT (id) DO UPDATE SET
                collection_id = excluded.collection_id, name = excluded.name,
                target = excluded.target, request = excluded.request, raw = excluded.raw,
                use_variables = excluded.use_variables, parent_id = excluded.parent_id,
                open = excluded.open, position = excluded.position,
                updated_ms = excluded.updated_ms, role = excluded.role",
            params![
                tab.id.to_string(),
                tab.collection.map(|c| c.to_string()),
                tab.name,
                tab.target,
                tab.request,
                tab.raw,
                tab.use_variables,
                tab.parent.map(|p| p.to_string()),
                tab.open,
                tab.position,
                to_ms(tab.updated_at),
                tab.role,
            ],
        )?;
        Ok(())
    }

    /// Deletes a tab and its send links (not the exchanges). Returns false
    /// if there is no such tab.
    pub fn delete_repeater_tab(&self, id: Uuid) -> Result<bool> {
        Ok(self.lock().execute(
            "DELETE FROM repeater_tabs WHERE id = ?1",
            params![id.to_string()],
        )? > 0)
    }

    pub fn add_repeater_send(&self, tab: Uuid, exchange: ExchangeId) -> Result<()> {
        self.lock().execute(
            "INSERT OR IGNORE INTO repeater_sends (tab_id, exchange_id) VALUES (?1, ?2)",
            params![tab.to_string(), exchange.to_string()],
        )?;
        Ok(())
    }

    /// Exchanges sent from a tab, newest first.
    pub fn repeater_sends(&self, tab: Uuid, limit: u32) -> Result<Vec<ExchangeId>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT s.exchange_id FROM repeater_sends s
             JOIN exchanges e ON e.id = s.exchange_id
             WHERE s.tab_id = ?1
             ORDER BY e.started_at_ms DESC, e.rowid DESC LIMIT ?2",
        )?;
        stmt.query_map(params![tab.to_string(), limit], |r| r.get::<_, String>(0))?
            .map(|row| Ok(ExchangeId::from_uuid(parse_uuid(&row?, "exchange id")?)))
            .collect()
    }

    // Variables -----------------------------------------------------------

    pub fn variables(&self) -> Result<Vec<Variable>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT name, value FROM variables ORDER BY name")?;
        Ok(stmt
            .query_map([], |r| {
                Ok(Variable {
                    name: r.get(0)?,
                    value: r.get(1)?,
                })
            })?
            .collect::<std::result::Result<_, _>>()?)
    }

    pub fn set_variable(&self, name: &str, value: &str) -> Result<()> {
        self.lock().execute(
            "INSERT INTO variables (name, value) VALUES (?1, ?2)
             ON CONFLICT (name) DO UPDATE SET value = excluded.value",
            params![name, value],
        )?;
        Ok(())
    }

    /// Returns false if there was no such variable.
    pub fn remove_variable(&self, name: &str) -> Result<bool> {
        Ok(self
            .lock()
            .execute("DELETE FROM variables WHERE name = ?1", params![name])?
            > 0)
    }
}
