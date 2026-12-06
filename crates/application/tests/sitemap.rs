use std::time::Duration;

use krypton_application::{Krypton, SiteMapQuery};
use krypton_domain::{Actor, ParamLocation};
use krypton_proxy::{CapturedExchange, CapturedMessage};
use krypton_scope::{HostMatcher, ScopeRule};

fn message(bytes: &[u8]) -> CapturedMessage {
    CapturedMessage {
        bytes: bytes.to_vec(),
        total_len: bytes.len() as u64,
        truncated: false,
    }
}

fn capture(app: &Krypton, method: &str, url: &str, request: &[u8], status: u16) {
    let host = url::Url::parse(url)
        .expect("url")
        .host_str()
        .expect("host")
        .to_string();
    app.capture_sink().record(CapturedExchange {
        id: uuid::Uuid::new_v4(),
        started_at: time::OffsetDateTime::now_utc(),
        duration: Duration::from_millis(2),
        method: method.into(),
        target: url.into(),
        host,
        port: 80,
        protocol: "HTTP/1.1".into(),
        request: message(request),
        original_request: None,
        original_response: None,
        rewrites: Vec::new(),
        response: Some(message(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n",
        )),
        status: Some(status),
        error: None,
        tunnel: false,
    });
}

fn setup() -> (tempfile::TempDir, Krypton) {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "map", &Actor::Cli).expect("init");
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::exact("shop.test").expect("host")),
    )
    .expect("scope");
    capture(
        &app,
        "GET",
        "http://shop.test/users/1?tab=orders",
        b"GET /users/1?tab=orders HTTP/1.1\r\nCookie: sid=x\r\n\r\n",
        200,
    );
    capture(
        &app,
        "GET",
        "http://shop.test/users/2",
        b"GET /users/2 HTTP/1.1\r\n\r\n",
        404,
    );
    capture(
        &app,
        "POST",
        "http://shop.test/login",
        b"POST /login HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=a&pass=b",
        302,
    );
    capture(
        &app,
        "GET",
        "http://cdn.test/app.js",
        b"GET /app.js HTTP/1.1\r\n\r\n",
        200,
    );
    (dir, app)
}

#[test]
fn captured_traffic_builds_the_site_map_with_current_scope() {
    let (_dir, app) = setup();
    let all = app.site_map(&SiteMapQuery::default()).expect("map");
    let rows: Vec<_> = all
        .iter()
        .map(|e| {
            (
                e.endpoint.key.host.as_str(),
                e.endpoint.key.method.as_str(),
                e.endpoint.key.path.as_str(),
                e.endpoint.hits,
                e.in_scope,
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            ("cdn.test", "GET", "/app.js", 1, false),
            ("shop.test", "POST", "/login", 1, true),
            ("shop.test", "GET", "/users/{n}", 2, true),
        ]
    );
    let users = &all[2];
    assert_eq!(users.endpoint.statuses, [(200, 1), (404, 1)]);
    assert_eq!(users.endpoint.content_types, [("text/html".to_string(), 2)]);

    let detail = app.site_map_endpoint(users.endpoint.id).expect("detail");
    let names: Vec<_> = detail
        .endpoint
        .params
        .iter()
        .map(|p| (p.location, p.name.as_str()))
        .collect();
    assert_eq!(
        names,
        [
            (ParamLocation::Cookie, "sid"),
            (ParamLocation::Query, "tab")
        ]
    );
    assert_eq!(detail.endpoint.sample_urls.len(), 2);
    assert!(detail.in_scope);
    assert!(!detail.scope_explanation.is_empty());

    let in_scope = app
        .site_map(&SiteMapQuery {
            in_scope_only: true,
            ..Default::default()
        })
        .expect("map");
    assert_eq!(in_scope.len(), 2);

    // A scope change shows up without reindexing.
    let rule = app.scope().expect("scope").rules()[0].id;
    app.remove_scope_rule(&Actor::Cli, rule).expect("remove");
    assert!(
        app.site_map(&SiteMapQuery::default())
            .expect("map")
            .iter()
            .all(|e| !e.in_scope)
    );
}

#[test]
fn the_index_is_rebuilt_from_history() {
    let (dir, app) = setup();
    let before = app.site_map(&SiteMapQuery::default()).expect("map");

    assert_eq!(app.rebuild_site_map(&Actor::Cli).expect("rebuild"), 4);
    let after = app.site_map(&SiteMapQuery::default()).expect("map");
    let shape = |m: &[krypton_application::SiteMapEndpoint]| {
        m.iter()
            .map(|e| {
                (
                    e.endpoint.key.clone(),
                    e.endpoint.hits,
                    e.endpoint.param_count,
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(shape(&before), shape(&after));
    assert_eq!(
        app.audit_log(1, 0).expect("audit")[0].action,
        "sitemap.rebuild"
    );

    // A project indexed by older rules (or never) is rebuilt on open.
    drop(app);
    let db = rusqlite::Connection::open(dir.path().join("krypton.db")).expect("db");
    db.execute_batch("DELETE FROM endpoints; DELETE FROM settings WHERE key = 'sitemap.version';")
        .expect("reset");
    drop(db);
    let reopened = Krypton::open(dir.path()).expect("open");
    assert_eq!(
        shape(&reopened.site_map(&SiteMapQuery::default()).expect("map")),
        shape(&after)
    );
}
