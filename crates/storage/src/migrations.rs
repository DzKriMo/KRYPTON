//! Schema migrations. Each entry moves the schema up by one version and
//! runs inside a transaction. Never edit a migration that has shipped;
//! add a new one instead.

use rusqlite::Connection;

use crate::StoreError;

const MIGRATIONS: &[&str] = &[
    // Version 1: initial schema.
    r#"
    CREATE TABLE project (
        singleton      INTEGER PRIMARY KEY CHECK (singleton = 1),
        id             TEXT    NOT NULL,
        name           TEXT    NOT NULL,
        created_at_ms  INTEGER NOT NULL,
        scope_version  INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE scope_rules (
        id        TEXT    PRIMARY KEY,
        position  INTEGER NOT NULL,
        spec      TEXT    NOT NULL
    );

    CREATE TABLE exchanges (
        id                  TEXT    PRIMARY KEY,
        source              TEXT    NOT NULL,
        method              TEXT    NOT NULL,
        url                 TEXT    NOT NULL,
        host                TEXT    NOT NULL,
        port                INTEGER NOT NULL,
        protocol            TEXT    NOT NULL,
        request_blob        TEXT    NOT NULL,
        request_size        INTEGER NOT NULL,
        request_truncated   INTEGER NOT NULL,
        response_blob       TEXT,
        response_size       INTEGER,
        response_truncated  INTEGER NOT NULL,
        status_code         INTEGER,
        started_at_ms       INTEGER NOT NULL,
        duration_ms         INTEGER,
        in_scope            INTEGER NOT NULL,
        error               TEXT
    );
    CREATE INDEX exchanges_started ON exchanges (started_at_ms DESC);
    CREATE INDEX exchanges_host ON exchanges (host);

    CREATE TABLE audit_log (
        id       TEXT    PRIMARY KEY,
        at_ms    INTEGER NOT NULL,
        actor    TEXT    NOT NULL,
        action   TEXT    NOT NULL,
        target   TEXT,
        outcome  TEXT    NOT NULL,
        detail   TEXT
    );
    CREATE INDEX audit_at ON audit_log (at_ms DESC);

    -- The audit log is append-only.
    CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
    CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
    "#,
];

/// The schema version this build writes.
pub const SCHEMA_VERSION: u32 = MIGRATIONS.len() as u32;

pub fn current_version(conn: &Connection) -> Result<u32, StoreError> {
    Ok(conn.pragma_query_value(None, "user_version", |row| row.get(0))?)
}

pub fn migrate(conn: &mut Connection) -> Result<(), StoreError> {
    let found = current_version(conn)?;
    if found > SCHEMA_VERSION {
        return Err(StoreError::NewerSchema {
            found,
            supported: SCHEMA_VERSION,
        });
    }
    for (index, sql) in MIGRATIONS.iter().enumerate().skip(found as usize) {
        let tx = conn.transaction()?;
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "user_version", index as u32 + 1)?;
        tx.commit()?;
    }
    Ok(())
}
