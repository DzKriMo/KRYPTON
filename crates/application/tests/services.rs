use std::time::Duration;

use krypton_application::{AppError, Krypton, MessagePart, Redaction};
use krypton_domain::{Actor, TrafficQuery};
use krypton_proxy::{CapturedExchange, CapturedMessage};
use krypton_scope::{HostMatcher, ScopeRule, Verdict};
use time::OffsetDateTime;
use uuid::Uuid;

fn project() -> (tempfile::TempDir, Krypton) {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "test", &Actor::Cli).expect("init");
    (dir, app)
}

fn message(bytes: &[u8]) -> CapturedMessage {
    CapturedMessage {
        bytes: bytes.to_vec(),
        total_len: bytes.len() as u64,
        truncated: false,
    }
}

fn captured(url: &str, host: &str) -> CapturedExchange {
    CapturedExchange {
        id: uuid::Uuid::new_v4(),
        started_at: OffsetDateTime::now_utc(),
        duration: Duration::from_millis(12),
        method: "GET".into(),
        target: url.into(),
        host: host.into(),
        port: 80,
        protocol: "HTTP/1.1".into(),
        request: message(
            format!("GET {url} HTTP/1.1\r\nHost: {host}\r\nCookie: session=secret\r\n\r\n")
                .as_bytes(),
        ),
        original_request: None,
        original_response: None,
        rewrites: Vec::new(),
        response: Some(message(
            b"HTTP/1.1 200 OK\r\nSet-Cookie: session=secret\r\nContent-Length: 2\r\n\r\nok",
        )),
        status: Some(200),
        error: None,
        tunnel: false,
    }
}

#[test]
fn init_is_audited_and_reopenable() {
    let (dir, app) = project();
    let log = app.audit_log(10, 0).expect("audit");
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].action, "project.create");
    assert_eq!(log[0].actor, "cli");

    let reopened = Krypton::open(dir.path()).expect("open");
    assert_eq!(reopened.project().expect("project").name, "test");
}

#[test]
fn scope_changes_are_versioned_and_audited() {
    let (_dir, app) = project();
    let rule = ScopeRule::include(HostMatcher::domain("example.com").expect("domain"));
    let id = rule.id;
    assert_eq!(app.add_scope_rule(&Actor::Cli, rule).expect("add"), 1);

    let decision = app.check_target("https://api.example.com/").expect("check");
    assert_eq!(decision.verdict, Verdict::InScope);
    assert_eq!(decision.policy_version, 1);

    let redirect = app
        .check_redirect("https://api.example.com/", "https://evil.net/")
        .expect("check");
    assert_eq!(redirect.verdict, Verdict::NotIncluded);

    assert_eq!(app.remove_scope_rule(&Actor::Cli, id).expect("remove"), 2);
    assert!(matches!(
        app.remove_scope_rule(&Actor::Cli, Uuid::new_v4()),
        Err(AppError::NotFound(_))
    ));

    let actions: Vec<_> = app
        .audit_log(10, 0)
        .expect("audit")
        .into_iter()
        .map(|e| e.action)
        .collect();
    assert_eq!(actions, vec!["scope.remove", "scope.add", "project.create"]);
}

#[test]
fn captures_are_stored_and_classified_by_scope() {
    let (_dir, app) = project();
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::exact("in.test").expect("host")),
    )
    .expect("add");

    let sink = app.capture_sink();
    sink.record(captured("http://in.test/a", "in.test"));
    sink.record(captured("http://out.test/b", "out.test"));

    let all = app
        .search_traffic(&TrafficQuery::default())
        .expect("search");
    assert_eq!(all.len(), 2);
    let scoped = app
        .search_traffic(&TrafficQuery {
            in_scope_only: true,
            ..Default::default()
        })
        .expect("search");
    assert_eq!(scoped.len(), 1);
    assert_eq!(scoped[0].url, "http://in.test/a");
    assert_eq!(scoped[0].duration_ms, Some(12));

    let overview = app.overview().expect("overview");
    assert_eq!(overview.exchanges, 2);
    assert_eq!(overview.in_scope_exchanges, 1);
    assert_eq!(overview.scope_rules, 1);
}

#[test]
fn tunnels_are_scoped_as_https() {
    let (_dir, app) = project();
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::exact("secure.test").expect("host"))
            .with_port(443)
            .expect("port"),
    )
    .expect("add");
    let mut tunnel = captured("secure.test:443", "secure.test");
    tunnel.method = "CONNECT".into();
    tunnel.port = 443;
    tunnel.tunnel = true;
    tunnel.response = None;
    app.capture_sink().record(tunnel);

    let records = app
        .search_traffic(&TrafficQuery::default())
        .expect("search");
    assert!(records[0].in_scope);
    assert_eq!(records[0].response_blob, None);
}

#[test]
fn messages_are_redacted_unless_revealed_and_reveal_is_audited() {
    let (_dir, app) = project();
    app.capture_sink()
        .record(captured("http://a.test/", "a.test"));
    let id = app
        .search_traffic(&TrafficQuery::default())
        .expect("search")[0]
        .id;
    let actor = Actor::Mcp(Some("tester".into()));

    let request = app
        .message(&actor, id, MessagePart::Request, Redaction::Redact)
        .expect("load")
        .expect("present");
    let text = String::from_utf8(request.bytes).expect("utf8");
    assert!(text.contains("Cookie: [redacted]"));
    assert!(!text.contains("secret"));
    assert_eq!(request.redacted_headers, 1);

    let response = app
        .message(&actor, id, MessagePart::Response, Redaction::Redact)
        .expect("load")
        .expect("present");
    assert!(!String::from_utf8_lossy(&response.bytes).contains("secret"));
    assert!(
        !app.audit_log(10, 0)
            .expect("audit")
            .iter()
            .any(|e| e.action == "traffic.reveal")
    );

    let raw = app
        .message(&Actor::Cli, id, MessagePart::Request, Redaction::Reveal)
        .expect("load")
        .expect("present");
    assert!(String::from_utf8_lossy(&raw.bytes).contains("session=secret"));
    let last = app.audit_log(1, 0).expect("audit").remove(0);
    assert_eq!(last.action, "traffic.reveal");
    assert_eq!(last.target, Some(id.to_string()));
}

#[test]
fn page_size_is_clamped() {
    let (_dir, app) = project();
    let sink = app.capture_sink();
    for i in 0..3 {
        sink.record(captured(&format!("http://a.test/{i}"), "a.test"));
    }
    let one = app
        .search_traffic(&TrafficQuery {
            limit: 1,
            ..Default::default()
        })
        .expect("search");
    assert_eq!(one.len(), 1);
    let huge = app
        .search_traffic(&TrafficQuery {
            limit: u32::MAX,
            ..Default::default()
        })
        .expect("search");
    assert_eq!(huge.len(), 3);
}

#[test]
fn interception_follows_scope_unless_told_otherwise() {
    use krypton_application::InterceptMode;
    use krypton_scope::PathPrefix;

    let (_dir, app) = project();
    let scoped = app.intercept_policy(InterceptMode::InScope);
    let everything = app.intercept_policy(InterceptMode::All);
    assert!(!scoped.should_intercept("shop.test", 443));
    assert!(everything.should_intercept("shop.test", 443));

    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::exact("shop.test").expect("host"))
            .with_path(PathPrefix::parse("/api").expect("path")),
    )
    .expect("add");
    assert!(scoped.should_intercept("shop.test", 443));
    assert!(!scoped.should_intercept("other.test", 443));
    assert!(!scoped.should_intercept("[::1]", 443));
}
