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
    // Version 2: link derived exchanges to their source, and per-project
    // settings.
    r#"
    ALTER TABLE exchanges ADD COLUMN parent_id TEXT;
    CREATE INDEX exchanges_parent ON exchanges (parent_id);

    CREATE TABLE settings (
        key    TEXT PRIMARY KEY,
        value  TEXT NOT NULL
    );
    "#,
    // Version 3: keep the original of requests edited while held.
    r#"
    ALTER TABLE exchanges ADD COLUMN original_request_blob TEXT;
    ALTER TABLE exchanges ADD COLUMN original_request_size INTEGER;
    "#,
    // Version 4: WebSocket messages, stored against their handshake.
    r#"
    CREATE TABLE ws_messages (
        exchange_id  TEXT    NOT NULL,
        seq          INTEGER NOT NULL,
        direction    TEXT    NOT NULL,
        opcode       INTEGER NOT NULL,
        payload      BLOB    NOT NULL,
        size         INTEGER NOT NULL,
        truncated    INTEGER NOT NULL,
        compressed   INTEGER NOT NULL,
        injected     INTEGER NOT NULL,
        at_ms        INTEGER NOT NULL,
        PRIMARY KEY (exchange_id, seq)
    );
    "#,
    // Version 5: the site map index (ADR 0007). Filled from history by the
    // application when a project is opened.
    r#"
    CREATE TABLE endpoints (
        id                INTEGER PRIMARY KEY,
        scheme            TEXT    NOT NULL,
        host              TEXT    NOT NULL,
        port              INTEGER NOT NULL,
        method            TEXT    NOT NULL,
        path              TEXT    NOT NULL,
        hits              INTEGER NOT NULL,
        first_seen_ms     INTEGER NOT NULL,
        last_seen_ms      INTEGER NOT NULL,
        last_exchange_id  TEXT    NOT NULL,
        last_url          TEXT    NOT NULL,
        UNIQUE (scheme, host, port, method, path)
    );

    CREATE TABLE endpoint_statuses (
        endpoint_id  INTEGER NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
        status       INTEGER NOT NULL,
        count        INTEGER NOT NULL,
        PRIMARY KEY (endpoint_id, status)
    );

    CREATE TABLE endpoint_content_types (
        endpoint_id   INTEGER NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
        content_type  TEXT    NOT NULL,
        count         INTEGER NOT NULL,
        PRIMARY KEY (endpoint_id, content_type)
    );

    CREATE TABLE endpoint_params (
        endpoint_id  INTEGER NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
        location     TEXT    NOT NULL,
        name         TEXT    NOT NULL,
        count        INTEGER NOT NULL,
        PRIMARY KEY (endpoint_id, location, name)
    );

    CREATE TABLE endpoint_urls (
        endpoint_id  INTEGER NOT NULL REFERENCES endpoints (id) ON DELETE CASCADE,
        url          TEXT    NOT NULL,
        PRIMARY KEY (endpoint_id, url)
    );
    "#,
    // Version 6: the Repeater workspace and project variables (ADR 0008).
    r#"
    CREATE TABLE repeater_collections (
        id        TEXT    PRIMARY KEY,
        name      TEXT    NOT NULL,
        position  INTEGER NOT NULL
    );

    CREATE TABLE repeater_tabs (
        id             TEXT    PRIMARY KEY,
        collection_id  TEXT    REFERENCES repeater_collections (id) ON DELETE SET NULL,
        name           TEXT    NOT NULL,
        target         TEXT    NOT NULL,
        request        TEXT    NOT NULL,
        raw            INTEGER NOT NULL,
        use_variables  INTEGER NOT NULL,
        parent_id      TEXT,
        open           INTEGER NOT NULL,
        position       INTEGER NOT NULL,
        updated_ms     INTEGER NOT NULL
    );

    CREATE TABLE repeater_sends (
        tab_id       TEXT NOT NULL REFERENCES repeater_tabs (id) ON DELETE CASCADE,
        exchange_id  TEXT NOT NULL,
        PRIMARY KEY (tab_id, exchange_id)
    );

    CREATE TABLE variables (
        name   TEXT PRIMARY KEY,
        value  TEXT NOT NULL
    );
    "#,
    // Version 7: match-and-replace rules, and on each exchange the response
    // as the server sent it and the rules that changed it (ADR 0011).
    r#"
    ALTER TABLE exchanges ADD COLUMN original_response_blob TEXT;
    ALTER TABLE exchanges ADD COLUMN original_response_size INTEGER;
    ALTER TABLE exchanges ADD COLUMN rewrites TEXT;

    CREATE TABLE rewrite_rules (
        id        TEXT    PRIMARY KEY,
        position  INTEGER NOT NULL,
        spec      TEXT    NOT NULL
    );
    "#,
    // Version 8: jobs that send many requests, their per-request results,
    // and the job each exchange came from (ADR 0014).
    r#"
    ALTER TABLE exchanges ADD COLUMN job_id TEXT;
    CREATE INDEX exchanges_job ON exchanges (job_id);

    CREATE TABLE jobs (
        id            TEXT    PRIMARY KEY,
        kind          TEXT    NOT NULL,
        name          TEXT    NOT NULL,
        spec          TEXT    NOT NULL,
        status        TEXT    NOT NULL,
        total         INTEGER NOT NULL,
        done          INTEGER NOT NULL,
        errors        INTEGER NOT NULL,
        limits        TEXT    NOT NULL,
        actor         TEXT    NOT NULL,
        created_ms    INTEGER NOT NULL,
        heartbeat_ms  INTEGER NOT NULL,
        finished_ms   INTEGER,
        error         TEXT
    );

    CREATE TABLE job_results (
        job_id       TEXT    NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
        seq          INTEGER NOT NULL,
        exchange_id  TEXT,
        payloads     TEXT    NOT NULL,
        status       INTEGER,
        length       INTEGER,
        duration_ms  INTEGER,
        error        TEXT,
        matches      TEXT    NOT NULL,
        extracts     TEXT    NOT NULL,
        PRIMARY KEY (job_id, seq)
    );
    "#,
    // Version 9: roles to send requests as, and the role a Repeater tab
    // sends as (ADR 0016).
    r#"
    CREATE TABLE roles (
        name        TEXT PRIMARY KEY,
        definition  TEXT NOT NULL,
        state       TEXT NOT NULL
    );
    ALTER TABLE repeater_tabs ADD COLUMN role TEXT;
    "#,
    // Version 10: scanner findings (ADR 0018).
    r#"
    CREATE TABLE findings (
        id           TEXT    PRIMARY KEY,
        key          TEXT    NOT NULL UNIQUE,
        check_id     TEXT    NOT NULL,
        title        TEXT    NOT NULL,
        severity     INTEGER NOT NULL,
        confidence   INTEGER NOT NULL,
        host         TEXT    NOT NULL,
        location     TEXT    NOT NULL,
        detail       TEXT    NOT NULL,
        description  TEXT    NOT NULL,
        remediation  TEXT    NOT NULL,
        reproduction TEXT    NOT NULL,
        evidence     TEXT    NOT NULL,
        count        INTEGER NOT NULL,
        status       TEXT    NOT NULL,
        first_ms     INTEGER NOT NULL,
        last_ms      INTEGER NOT NULL
    );
    CREATE INDEX findings_severity ON findings (severity DESC, last_ms DESC);
    "#,
    // Version 11: probes waiting for an out-of-band callback (ADR 0020).
    r#"
    CREATE TABLE callback_probes (
        id        TEXT    PRIMARY KEY,
        sighting  TEXT    NOT NULL,
        sent_ms   INTEGER NOT NULL
    );
    "#,
    // Version 12: test plans and hypotheses from agents (ADR 0021).
    r#"
    CREATE TABLE test_plans (
        id          TEXT    PRIMARY KEY,
        body        TEXT    NOT NULL,
        created_ms  INTEGER NOT NULL
    );
    CREATE TABLE hypotheses (
        id          TEXT    PRIMARY KEY,
        body        TEXT    NOT NULL,
        created_ms  INTEGER NOT NULL
    );
    "#,
    // Version 13: installed plugins (ADR 0026).
    r#"
    CREATE TABLE plugins (
        id            TEXT    PRIMARY KEY,
        manifest      TEXT    NOT NULL,
        sha256        TEXT    NOT NULL,
        enabled       INTEGER NOT NULL,
        installed_by  TEXT    NOT NULL,
        installed_ms  INTEGER NOT NULL
    );
    "#,
    // Version 14: small blobs kept in the database. A file per blob cost
    // milliseconds each on Windows, most of the time to record a capture.
    r#"
    CREATE TABLE inline_blobs (
        id    TEXT PRIMARY KEY,
        data  BLOB NOT NULL
    ) WITHOUT ROWID;
    "#,
];

/// The schema version this build writes.
pub const SCHEMA_VERSION: u32 = MIGRATIONS.len() as u32;

pub fn current_version(conn: &Connection) -> Result<u32, StoreError> {
    Ok(conn.pragma_query_value(None, "user_version", |row| row.get(0))?)
}

pub fn migrate(conn: &mut Connection) -> Result<(), StoreError> {
    migrate_to(conn, SCHEMA_VERSION)
}

fn migrate_to(conn: &mut Connection, target: u32) -> Result<(), StoreError> {
    let found = current_version(conn)?;
    if found > SCHEMA_VERSION {
        return Err(StoreError::NewerSchema {
            found,
            supported: SCHEMA_VERSION,
        });
    }
    for (index, sql) in MIGRATIONS
        .iter()
        .enumerate()
        .take(target as usize)
        .skip(found as usize)
    {
        let tx = conn.transaction()?;
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "user_version", index as u32 + 1)?;
        tx.commit()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A project written by schema version 1 keeps its data when opened by
    /// a newer build.
    #[test]
    fn version_1_projects_upgrade_in_place() {
        let mut conn = Connection::open_in_memory().expect("open");
        migrate_to(&mut conn, 1).expect("v1");
        assert_eq!(current_version(&conn).expect("version"), 1);
        conn.execute(
            "INSERT INTO exchanges (id, source, method, url, host, port, protocol,
                request_blob, request_size, request_truncated, response_truncated,
                started_at_ms, in_scope)
             VALUES ('e1', 'proxy', 'GET', 'http://a.test/', 'a.test', 80, 'HTTP/1.1',
                'b1', 10, 0, 0, 1000, 1)",
            [],
        )
        .expect("insert v1 row");

        migrate(&mut conn).expect("upgrade");
        assert_eq!(current_version(&conn).expect("version"), SCHEMA_VERSION);
        let (url, parent): (String, Option<String>) = conn
            .query_row(
                "SELECT url, parent_id FROM exchanges WHERE id = 'e1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("row survives");
        assert_eq!(url, "http://a.test/");
        assert_eq!(parent, None);
        conn.execute("INSERT INTO settings (key, value) VALUES ('k', 'v')", [])
            .expect("settings table exists");
    }

    #[test]
    fn migrating_twice_changes_nothing() {
        let mut conn = Connection::open_in_memory().expect("open");
        migrate(&mut conn).expect("first");
        migrate(&mut conn).expect("second");
        assert_eq!(current_version(&conn).expect("version"), SCHEMA_VERSION);
    }
}
