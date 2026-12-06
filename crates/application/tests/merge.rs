//! Two testers share work by exporting and merging: traffic and findings
//! join, decisions travel, conflicting decisions are reported, and scope
//! is only widened when asked.

use std::time::Duration;

use krypton_application::{ExportOptions, Krypton, NewHypothesis, Redactor};
use krypton_domain::{Actor, FindingQuery, FindingStatus};
use krypton_proxy::{CapturedExchange, CapturedMessage};
use krypton_scope::{HostMatcher, ScopeRule};
use time::OffsetDateTime;

fn capture(app: &Krypton, url: &str, body: &str) {
    let request = format!("GET {url} HTTP/1.1\r\nHost: shop.test\r\n\r\n").into_bytes();
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes();
    app.capture_sink().record(CapturedExchange {
        id: uuid::Uuid::new_v4(),
        started_at: OffsetDateTime::now_utc(),
        duration: Duration::from_millis(2),
        method: "GET".into(),
        target: url.into(),
        host: "shop.test".into(),
        port: 443,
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
}

fn export(app: &Krypton, dir: &std::path::Path) {
    app.export_project(
        &Actor::Cli,
        dir,
        &ExportOptions {
            redactor: Redactor::new(&[]).expect("redactor"),
            in_scope_only: false,
        },
    )
    .expect("export");
}

fn status(app: &Krypton, check: &str) -> FindingStatus {
    app.findings(&FindingQuery::default())
        .expect("findings")
        .into_iter()
        .find(|f| f.check == check)
        .expect("finding")
        .status
}

fn id_of(app: &Krypton, check: &str) -> uuid::Uuid {
    app.findings(&FindingQuery::default())
        .expect("findings")
        .into_iter()
        .find(|f| f.check == check)
        .expect("finding")
        .id
}

#[test]
fn teammates_merge_their_work() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ann = Krypton::init(&dir.path().join("ann"), "shop", &Actor::Cli).expect("init");
    ann.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::exact("shop.test").expect("host")),
    )
    .expect("rule");
    capture(&ann, "https://shop.test/a", "hello");
    assert_eq!(status(&ann, "missing-hsts"), FindingStatus::Open);

    // Bob starts from Ann's export, confirms her finding, finds more, and
    // widens his own scope.
    export(&ann, &dir.path().join("from-ann"));
    let (bob, _) = Krypton::import_project(
        &Actor::Cli,
        &dir.path().join("from-ann"),
        &dir.path().join("bob"),
        None,
    )
    .expect("import");
    bob.mark_finding(
        &Actor::Cli,
        id_of(&bob, "missing-hsts"),
        FindingStatus::Confirmed,
    )
    .expect("mark");
    bob.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::exact("api.shop.test").expect("host")),
    )
    .expect("rule");
    capture(&bob, "https://shop.test/b", "key AKIAABCDEFGHIJKLMNOP");
    bob.record_hypothesis(
        &Actor::Cli,
        NewHypothesis {
            title: "Orders of others are readable".into(),
            class: "idor".into(),
            host: "shop.test".into(),
            location: "GET /orders/{n}".into(),
            reasoning: "ids are sequential".into(),
            evidence: Vec::new(),
        },
    )
    .expect("hypothesis");
    export(&bob, &dir.path().join("from-bob"));

    let agent = Actor::Mcp(None);
    assert!(
        ann.merge_project(&agent, &dir.path().join("from-bob"), false)
            .is_err()
    );
    let merged = ann
        .merge_project(&Actor::Cli, &dir.path().join("from-bob"), false)
        .expect("merge");
    assert_eq!(merged.exchanges_added, 1, "only Bob's new exchange");
    assert_eq!(merged.exchanges_already_here, 1);
    assert_eq!(
        merged.findings_updated, 1,
        "Bob's decision on an open finding"
    );
    assert!(merged.findings_added >= 1, "Bob's new finding");
    assert_eq!(merged.hypotheses_added, 1);
    assert!(merged.conflicts.is_empty());
    assert_eq!(
        merged.scope_not_added.len(),
        1,
        "scope is not widened unasked"
    );
    assert_eq!(ann.scope().expect("scope").rules().len(), 1);
    assert_eq!(status(&ann, "missing-hsts"), FindingStatus::Confirmed);
    assert_eq!(status(&ann, "secret-in-response"), FindingStatus::Open);

    // Both decide differently on the leaked key: Ann's decision stays and
    // the conflict is reported.
    ann.mark_finding(
        &Actor::Cli,
        id_of(&ann, "secret-in-response"),
        FindingStatus::FalsePositive,
    )
    .expect("mark");
    bob.mark_finding(
        &Actor::Cli,
        id_of(&bob, "secret-in-response"),
        FindingStatus::Confirmed,
    )
    .expect("mark");
    export(&bob, &dir.path().join("from-bob-2"));
    let again = ann
        .merge_project(&Actor::Cli, &dir.path().join("from-bob-2"), true)
        .expect("merge again");
    assert_eq!(again.exchanges_added, 0);
    assert_eq!(again.conflicts.len(), 1, "{again:?}");
    assert_eq!(
        status(&ann, "secret-in-response"),
        FindingStatus::FalsePositive
    );
    assert_eq!(again.scope_added.len(), 1, "asked for, so added");
    assert_eq!(ann.scope().expect("scope").rules().len(), 2);
}
