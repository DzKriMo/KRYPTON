//! Retention removes old history, keeps evidence, and cleans up the blob
//! files left behind.

use std::time::Duration;

use krypton_application::{Krypton, NewHypothesis, RetentionPolicy};
use krypton_domain::{Actor, ExchangeId, TrafficQuery};
use krypton_proxy::{CapturedExchange, CapturedMessage};
use krypton_scope::{HostMatcher, ScopeRule};
use time::OffsetDateTime;

fn capture(app: &Krypton, host: &str, days_ago: i64) -> ExchangeId {
    let id = uuid::Uuid::new_v4();
    let request = format!("GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes();
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec();
    app.capture_sink().record(CapturedExchange {
        id,
        started_at: OffsetDateTime::now_utc() - time::Duration::days(days_ago),
        duration: Duration::from_millis(3),
        method: "GET".into(),
        target: format!("http://{host}/"),
        host: host.into(),
        port: 80,
        protocol: "HTTP/1.1".into(),
        request: CapturedMessage {
            total_len: request.len() as u64,
            bytes: request,
            truncated: false,
        },
        original_request: None,
        original_response: None,
        rewrites: Vec::new(),
        response: Some(CapturedMessage {
            total_len: response.len() as u64,
            bytes: response,
            truncated: false,
        }),
        status: Some(200),
        error: None,
        tunnel: false,
    });
    ExchangeId::from_uuid(id)
}

fn blob_files(dir: &std::path::Path) -> usize {
    walk(&dir.join("blobs"))
}

fn walk(dir: &std::path::Path) -> usize {
    std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|e| {
                    let path = e.path();
                    if path.is_dir() { walk(&path) } else { 1 }
                })
                .sum()
        })
        .unwrap_or(0)
}

#[test]
fn old_history_goes_and_evidence_stays() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "shop", &Actor::Cli).expect("init");
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::exact("shop.test").expect("host")),
    )
    .expect("rule");

    let old = capture(&app, "shop.test", 40);
    let evidence = capture(&app, "shop.test", 40);
    let recent = capture(&app, "shop.test", 1);
    let outside_old = capture(&app, "cdn.test", 10);
    let outside_new = capture(&app, "cdn.test", 1);
    app.record_hypothesis(
        &Actor::Cli,
        NewHypothesis {
            title: "kept".into(),
            class: "idor".into(),
            host: "shop.test".into(),
            location: "GET /".into(),
            reasoning: "evidence must survive".into(),
            evidence: vec![evidence],
        },
    )
    .expect("hypothesis");
    let stray = dir.path().join("blobs").join("ab");
    std::fs::create_dir_all(&stray).expect("mkdir");
    std::fs::write(stray.join("half.krypton-tmp"), b"x").expect("write");
    let files_before = blob_files(dir.path());

    let policy = RetentionPolicy {
        max_age_days: Some(30),
        out_of_scope_days: Some(7),
        max_exchanges: None,
    };
    let agent = Actor::Mcp(Some("agent".into()));
    assert!(app.prune_history(&agent, &policy, false).is_err());
    assert!(app.set_retention_policy(&agent, Some(policy)).is_err());

    let dry = app
        .prune_history(&Actor::Cli, &policy, true)
        .expect("dry run");
    assert_eq!(dry.exchanges, 2, "the old one and the old out-of-scope one");
    assert_eq!(dry.kept, 1, "the evidence");
    assert_eq!(dry.stray_files, 1);
    assert_eq!(
        blob_files(dir.path()),
        files_before,
        "a dry run removes nothing"
    );

    app.set_retention_policy(&Actor::Cli, Some(policy))
        .expect("set");
    let done = app
        .apply_retention(&Actor::Cli)
        .expect("apply")
        .expect("a policy is set");
    assert_eq!(done.exchanges, 2);
    assert!(done.bytes > 0);

    let left: Vec<ExchangeId> = app
        .search_traffic(&TrafficQuery::default())
        .expect("traffic")
        .into_iter()
        .map(|r| r.id)
        .collect();
    for kept in [evidence, recent, outside_new] {
        assert!(left.contains(&kept));
    }
    for gone in [old, outside_old] {
        assert!(!left.contains(&gone));
    }
    // Small messages are kept in the database, so the only file was the
    // stray one, which is gone; the removed messages show in done.bytes.
    assert_eq!(files_before, 1);
    assert_eq!(blob_files(dir.path()), 0);

    let audit = app.audit_log(20, 0).expect("audit");
    assert!(audit.iter().any(|e| e.action == "history.prune"));
    assert!(audit.iter().any(|e| e.action == "history.retention"));
}
