//! Match-and-replace rules (ADR 0011), kept in order as JSON specs.

use krypton_domain::RewriteRule;
use rusqlite::params;
use uuid::Uuid;

use crate::store::{Store, StoreError};

type Result<T> = std::result::Result<T, StoreError>;

fn spec(rule: &RewriteRule) -> Result<String> {
    serde_json::to_string(rule).map_err(|e| StoreError::Corrupt(e.to_string()))
}

impl Store {
    /// Rules in the order they apply.
    pub fn rewrite_rules(&self) -> Result<Vec<RewriteRule>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT spec FROM rewrite_rules ORDER BY position")?;
        stmt.query_map([], |r| r.get::<_, String>(0))?
            .map(|row| {
                serde_json::from_str(&row?)
                    .map_err(|e| StoreError::Corrupt(format!("rewrite rule: {e}")))
            })
            .collect()
    }

    /// Adds a rule after the existing ones.
    pub fn insert_rewrite_rule(&self, rule: &RewriteRule) -> Result<()> {
        self.lock().execute(
            "INSERT INTO rewrite_rules (id, position, spec)
             VALUES (?1, (SELECT COALESCE(MAX(position) + 1, 0) FROM rewrite_rules), ?2)",
            params![rule.id.to_string(), spec(rule)?],
        )?;
        self.rules_changed();
        Ok(())
    }

    /// Replaces a rule, keeping its position. Returns false if there is no
    /// such rule.
    pub fn update_rewrite_rule(&self, rule: &RewriteRule) -> Result<bool> {
        let changed = self.lock().execute(
            "UPDATE rewrite_rules SET spec = ?2 WHERE id = ?1",
            params![rule.id.to_string(), spec(rule)?],
        )? > 0;
        self.rules_changed();
        Ok(changed)
    }

    /// Returns false if there was no such rule.
    pub fn delete_rewrite_rule(&self, id: Uuid) -> Result<bool> {
        let changed = self.lock().execute(
            "DELETE FROM rewrite_rules WHERE id = ?1",
            params![id.to_string()],
        )? > 0;
        self.rules_changed();
        Ok(changed)
    }
}
