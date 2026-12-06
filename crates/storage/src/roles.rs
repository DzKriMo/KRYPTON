//! Roles and what they have picked up while sending (ADR 0016).

use krypton_domain::{Role, RoleDefinition, RoleState};
use rusqlite::{OptionalExtension, params};

use crate::store::{Store, StoreError};

type Result<T> = std::result::Result<T, StoreError>;

fn json<T: serde::Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(|e| StoreError::Corrupt(e.to_string()))
}

fn parse<T: serde::de::DeserializeOwned>(text: &str, what: &str) -> Result<T> {
    serde_json::from_str(text).map_err(|e| StoreError::Corrupt(format!("{what}: {e}")))
}

impl Store {
    pub fn roles(&self) -> Result<Vec<Role>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT definition, state FROM roles ORDER BY name")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        rows.map(|row| {
            let (definition, state) = row?;
            Ok(Role {
                definition: parse(&definition, "role")?,
                state: parse(&state, "role state")?,
            })
        })
        .collect()
    }

    pub fn role(&self, name: &str) -> Result<Option<Role>> {
        self.lock()
            .query_row(
                "SELECT definition, state FROM roles WHERE name = ?1",
                params![name],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .optional()?
            .map(|(definition, state)| {
                Ok(Role {
                    definition: parse(&definition, "role")?,
                    state: parse(&state, "role state")?,
                })
            })
            .transpose()
    }

    /// Adds a role or changes its definition, keeping what it has picked
    /// up.
    pub fn save_role(&self, definition: &RoleDefinition) -> Result<()> {
        self.lock().execute(
            "INSERT INTO roles (name, definition, state) VALUES (?1, ?2, ?3)
             ON CONFLICT (name) DO UPDATE SET definition = excluded.definition",
            params![
                definition.name,
                json(definition)?,
                json(&RoleState::default())?
            ],
        )?;
        Ok(())
    }

    pub fn set_role_state(&self, name: &str, state: &RoleState) -> Result<bool> {
        Ok(self.lock().execute(
            "UPDATE roles SET state = ?2 WHERE name = ?1",
            params![name, json(state)?],
        )? > 0)
    }

    pub fn remove_role(&self, name: &str) -> Result<bool> {
        Ok(self
            .lock()
            .execute("DELETE FROM roles WHERE name = ?1", params![name])?
            > 0)
    }
}
