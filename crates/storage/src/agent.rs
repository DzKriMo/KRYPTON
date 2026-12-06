//! Test plans and hypotheses (ADR 0021), each kept whole as JSON.

use krypton_domain::{Hypothesis, TestPlan};
use rusqlite::{OptionalExtension, params};
use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::store::{Store, StoreError, to_ms};

type Result<T> = std::result::Result<T, StoreError>;

fn to_json(value: &impl Serialize) -> Result<String> {
    serde_json::to_string(value).map_err(|e| StoreError::Corrupt(e.to_string()))
}

fn from_json<T: DeserializeOwned>(text: &str) -> Result<T> {
    serde_json::from_str(text).map_err(|e| StoreError::Corrupt(format!("stored record: {e}")))
}

impl Store {
    fn put(&self, table: &str, id: Uuid, body: &str, created_ms: i64) -> Result<()> {
        self.lock().execute(
            &format!(
                "INSERT INTO {table} (id, body, created_ms) VALUES (?1, ?2, ?3)
                 ON CONFLICT (id) DO UPDATE SET body = excluded.body"
            ),
            params![id.to_string(), body, created_ms],
        )?;
        Ok(())
    }

    fn get<T: DeserializeOwned>(&self, table: &str, id: Uuid) -> Result<Option<T>> {
        let body: Option<String> = self
            .lock()
            .query_row(
                &format!("SELECT body FROM {table} WHERE id = ?1"),
                params![id.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        body.map(|b| from_json(&b)).transpose()
    }

    fn all<T: DeserializeOwned>(&self, table: &str) -> Result<Vec<T>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(&format!(
            "SELECT body FROM {table} ORDER BY created_ms DESC"
        ))?;
        let bodies = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        bodies.iter().map(|b| from_json(b)).collect()
    }

    /// Adds a plan or replaces the stored one with the same id.
    pub fn save_plan(&self, plan: &TestPlan) -> Result<()> {
        self.put(
            "test_plans",
            plan.id,
            &to_json(plan)?,
            to_ms(plan.proposed_at),
        )
    }

    pub fn plan(&self, id: Uuid) -> Result<Option<TestPlan>> {
        self.get("test_plans", id)
    }

    /// Every plan, newest first.
    pub fn plans(&self) -> Result<Vec<TestPlan>> {
        self.all("test_plans")
    }

    pub fn save_hypothesis(&self, hypothesis: &Hypothesis) -> Result<()> {
        self.put(
            "hypotheses",
            hypothesis.id,
            &to_json(hypothesis)?,
            to_ms(hypothesis.created_at),
        )
    }

    pub fn hypothesis(&self, id: Uuid) -> Result<Option<Hypothesis>> {
        self.get("hypotheses", id)
    }

    /// Every hypothesis, newest first.
    pub fn hypotheses(&self) -> Result<Vec<Hypothesis>> {
        self.all("hypotheses")
    }
}
