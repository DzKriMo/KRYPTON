use krypton_domain::{
    Actor, AuditEvent, AuditOutcome, ExchangeId, ExchangeRecord, Source, TrafficQuery,
};
use krypton_scope::{HostMatcher, ScopeRule};
use krypton_storage::{DB_FILE, Store, StoreError};
use time::OffsetDateTime;

fn project() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::create(dir.path(), "test").expect("create");
    (dir, store)
}

/// Stored timestamps have millisecond precision.
fn now_ms() -> OffsetDateTime {
    let now = OffsetDateTime::now_utc();
    now.replace_nanosecond(now.nanosecond() / 1_000_000 * 1_000_000)
        .expect("valid")
}

fn record(store: &Store, url: &str, host: &str, status: u16, in_scope: bool) -> ExchangeRecord {
    let request_blob = store.put_blob(b"GET / HTTP/1.1\r\n\r\n").expect("blob");
    ExchangeRecord {
        id: ExchangeId::new(),
        source: Source::Proxy,
        method: "GET".into(),
        url: url.into(),
        host: host.into(),
        port: 80,
        protocol: "HTTP/1.1".into(),
        request_blob,
        request_size: 18,
        request_truncated: false,
        original_request_blob: None,
        original_request_size: None,
        response_blob: None,
        response_size: None,
        response_truncated: false,
        original_response_blob: None,
        original_response_size: None,
        rewrites: Vec::new(),
        job: None,
        status_code: Some(status),
        started_at: now_ms(),
        duration_ms: Some(5),
        in_scope,
        error: None,
        parent: None,
    }
}

#[test]
fn create_open_and_refuse_overwrite() {
    let (dir, store) = project();
    let info = store.project().expect("project");
    assert_eq!(info.name, "test");
    assert_eq!(info.schema_version, 12);
    drop(store);

    let reopened = Store::open(dir.path()).expect("open");
    assert_eq!(reopened.project().expect("project").id, info.id);
    assert!(matches!(
        Store::create(dir.path(), "again"),
        Err(StoreError::AlreadyExists(_))
    ));
}

#[test]
fn opening_a_non_project_fails() {
    let dir = tempfile::tempdir().expect("tempdir");
    assert!(matches!(
        Store::open(dir.path()),
        Err(StoreError::NotAProject(_))
    ));
}

#[test]
fn newer_schema_is_refused() {
    let (dir, store) = project();
    drop(store);
    let conn = rusqlite::Connection::open(dir.path().join(DB_FILE)).expect("open");
    conn.pragma_update(None, "user_version", 99)
        .expect("pragma");
    drop(conn);
    assert!(matches!(
        Store::open(dir.path()),
        Err(StoreError::NewerSchema { found: 99, .. })
    ));
}

#[test]
fn scope_rules_keep_order_and_bump_version() {
    let (_dir, store) = project();
    assert_eq!(store.scope_policy().expect("policy").version(), 0);

    let a = ScopeRule::include(HostMatcher::domain("example.com").expect("domain"));
    let b = ScopeRule::exclude(HostMatcher::exact("admin.example.com").expect("host"));
    assert_eq!(store.add_scope_rule(&a).expect("add"), 1);
    assert_eq!(store.add_scope_rule(&b).expect("add"), 2);

    let policy = store.scope_policy().expect("policy");
    assert_eq!(policy.version(), 2);
    assert_eq!(policy.rules(), &[a.clone(), b.clone()]);

    assert_eq!(store.remove_scope_rule(a.id).expect("remove"), Some(3));
    assert_eq!(store.remove_scope_rule(a.id).expect("remove"), None);
    assert_eq!(store.scope_policy().expect("policy").rules(), &[b]);
}

#[test]
fn blobs_round_trip() {
    let (_dir, store) = project();
    let bytes: Vec<u8> = (0..=255).collect();
    let id = store.put_blob(&bytes).expect("put");
    assert_eq!(store.blob(id).expect("get"), bytes);
}

#[test]
fn exchanges_round_trip_and_search() {
    let (_dir, store) = project();
    let a = record(&store, "http://a.test/login", "a.test", 200, true);
    let b = record(&store, "http://B.test/100%_done", "B.test", 404, false);
    store.insert_exchange(&a).expect("insert");
    store.insert_exchange(&b).expect("insert");

    assert_eq!(store.exchange(a.id).expect("get"), Some(a.clone()));
    assert_eq!(store.exchange(ExchangeId::new()).expect("get"), None);
    assert_eq!(store.exchange_counts().expect("counts"), (2, 1));

    let all = store
        .search_exchanges(&TrafficQuery::default())
        .expect("search");
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].id, b.id, "newest first");

    let by_host = store
        .search_exchanges(&TrafficQuery {
            host: Some("b.TEST".into()),
            ..Default::default()
        })
        .expect("search");
    assert_eq!(by_host.len(), 1);
    assert_eq!(by_host[0].host, "b.test");

    let scoped = store
        .search_exchanges(&TrafficQuery {
            in_scope_only: true,
            ..Default::default()
        })
        .expect("search");
    assert_eq!(scoped.iter().map(|r| r.id).collect::<Vec<_>>(), vec![a.id]);

    // LIKE wildcards in the search text are matched literally.
    let literal = store
        .search_exchanges(&TrafficQuery {
            url_contains: Some("100%_".into()),
            ..Default::default()
        })
        .expect("search");
    assert_eq!(literal.len(), 1);
    let wildcard = store
        .search_exchanges(&TrafficQuery {
            url_contains: Some("%".into()),
            ..Default::default()
        })
        .expect("search");
    assert_eq!(wildcard.len(), 1);

    let paged = store
        .search_exchanges(&TrafficQuery {
            limit: 1,
            offset: 1,
            ..Default::default()
        })
        .expect("search");
    assert_eq!(paged.iter().map(|r| r.id).collect::<Vec<_>>(), vec![a.id]);
}

#[test]
fn audit_log_is_append_only() {
    let (dir, store) = project();
    let event = AuditEvent::now(
        &Actor::Mcp(Some("client".into())),
        "search_traffic",
        AuditOutcome::Allowed,
    )
    .with_target("a.test")
    .with_detail("limit=10");
    store.append_audit(&event).expect("append");

    let mut stored = store.audit_events(10, 0).expect("events");
    assert_eq!(stored.len(), 1);
    let got = stored.remove(0);
    assert_eq!(got.actor, "mcp:client");
    assert_eq!(got.target.as_deref(), Some("a.test"));
    assert_eq!(got.outcome, AuditOutcome::Allowed);

    let conn = rusqlite::Connection::open(dir.path().join(DB_FILE)).expect("open");
    assert!(conn.execute("DELETE FROM audit_log", []).is_err());
    assert!(
        conn.execute("UPDATE audit_log SET actor = 'x'", [])
            .is_err()
    );
}

#[test]
fn parent_links_and_settings_persist() {
    let (_dir, store) = project();
    let original = record(&store, "http://a.test/", "a.test", 200, true);
    let mut replay = record(&store, "http://a.test/", "a.test", 200, true);
    replay.parent = Some(original.id);
    store.insert_exchange(&original).expect("insert");
    store.insert_exchange(&replay).expect("insert");
    assert_eq!(
        store
            .exchange(replay.id)
            .expect("get")
            .expect("present")
            .parent,
        Some(original.id)
    );

    assert_eq!(store.setting("mcp.send").expect("get"), None);
    store.set_setting("mcp.send", "in_scope").expect("set");
    store.set_setting("mcp.send", "off").expect("overwrite");
    assert_eq!(
        store.setting("mcp.send").expect("get").as_deref(),
        Some("off")
    );
}

#[test]
fn websocket_messages_round_trip_in_order() {
    use krypton_domain::{WsDirection, WsMessage};

    let (_dir, store) = project();
    let handshake = record(&store, "http://a.test/ws", "a.test", 101, true);
    store.insert_exchange(&handshake).expect("insert");
    let at = now_ms();
    let message = |seq: u64, direction, payload: &[u8]| WsMessage {
        exchange: handshake.id,
        seq,
        direction,
        opcode: 1,
        payload: payload.to_vec(),
        size: payload.len() as u64,
        truncated: false,
        compressed: false,
        injected: seq == 2,
        at,
    };
    // Inserted out of order; read back by sequence.
    store
        .insert_ws_message(&message(1, WsDirection::ServerToClient, b"pong"))
        .expect("insert");
    store
        .insert_ws_message(&message(0, WsDirection::ClientToServer, b"ping"))
        .expect("insert");
    store
        .insert_ws_message(&message(
            2,
            WsDirection::ClientToServer,
            &[0, 159, 146, 150],
        ))
        .expect("insert");

    let all = store.ws_messages(handshake.id, 10, 0).expect("read");
    assert_eq!(all.iter().map(|m| m.seq).collect::<Vec<_>>(), vec![0, 1, 2]);
    assert_eq!(all[1], message(1, WsDirection::ServerToClient, b"pong"));
    assert!(all[2].injected);
    assert_eq!(store.ws_message_count(handshake.id).expect("count"), 3);
    assert_eq!(
        store.ws_messages(handshake.id, 1, 2).expect("page").len(),
        1
    );

    // The same sequence number twice is refused.
    assert!(
        store
            .insert_ws_message(&message(0, WsDirection::ClientToServer, b"again"))
            .is_err()
    );
}
