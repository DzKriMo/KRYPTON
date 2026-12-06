//! Reports and exports leave credentials behind, and an export imports
//! back into a working project.

use std::time::Duration;

use base64::Engine;
use krypton_application::{
    ClientOptions, ExportOptions, Krypton, Redactor, ReportOptions, SendRequest,
    default_client_options, render_html, render_markdown,
};
use krypton_domain::{Actor, FindingQuery, TrafficQuery};
use krypton_scope::{HostMatcher, ScopeRule};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const KEY: &str = "AKIAABCDEFGHIJKLMNOP";
const COOKIE: &str = "sid=cookie-value-1234";

fn options() -> ClientOptions {
    let mut options = default_client_options().expect("options");
    options.connect_timeout = Duration::from_secs(5);
    options.idle_timeout = Duration::from_secs(5);
    options
}

/// A page that leaks a cloud key, with a script tag in it for the HTML
/// report to escape.
async fn serve() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let body = format!("<script>alert(1)</script> config: {KEY}");
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

fn report_options(redactor: Redactor) -> ReportOptions {
    ReportOptions {
        min_severity: None,
        statuses: Vec::new(),
        host: None,
        include_messages: true,
        redactor,
    }
}

#[tokio::test]
async fn reports_and_exports_are_redacted_and_imports_work() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(&dir.path().join("p"), "shop", &Actor::Cli).expect("init");
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::network("127.0.0.1").expect("ip")),
    )
    .expect("rule");
    let port = serve().await;
    app.send_request(
        &Actor::Cli,
        SendRequest::new(
            format!("http://127.0.0.1:{port}"),
            format!(
                "GET /config?token=tok-5678&q=1 HTTP/1.1\r\nHost: app\r\nCookie: {COOKIE}\r\n\r\n"
            )
            .into_bytes(),
        ),
        &options(),
    )
    .await
    .expect("send");
    let findings = app.findings(&FindingQuery::default()).expect("findings");
    assert!(findings.iter().any(|f| f.check == "secret-in-response"));

    // Reports.
    let report = app
        .report(
            &Actor::Cli,
            &report_options(Redactor::new(&[]).expect("redactor")),
        )
        .expect("report");
    assert!(report.redacted);
    let markdown = render_markdown(&report);
    let html = render_html(&report);
    let json = serde_json::to_string(&report).expect("json");
    for text in [&markdown, &html, &json] {
        assert!(!text.contains(KEY), "the key leaked");
        assert!(!text.contains("cookie-value-1234"), "the cookie leaked");
        assert!(!text.contains("tok-5678"), "the token leaked");
    }
    assert!(markdown.contains("# Findings for shop"));
    assert!(html.contains("&lt;script&gt;"));
    assert!(!html.contains("<script>"));
    assert!(json.contains("\"format\":\"krypton-report/1\""));

    let agent = Actor::Mcp(Some("agent".into()));
    assert!(
        app.report(&agent, &report_options(Redactor::none()))
            .is_err()
    );
    let revealed = app
        .report(&Actor::Cli, &report_options(Redactor::none()))
        .expect("revealed");
    assert!(render_markdown(&revealed).contains(KEY));

    // Export.
    let export = dir.path().join("export");
    let options = ExportOptions {
        redactor: Redactor::new(&[]).expect("redactor"),
        in_scope_only: false,
    };
    assert!(app.export_project(&agent, &export, &options).is_err());
    let manifest = app
        .export_project(&Actor::Cli, &export, &options)
        .expect("export");
    assert_eq!(manifest.exchanges, 1);
    assert!(manifest.redacted);
    let lines = std::fs::read_to_string(export.join("exchanges.jsonl")).expect("read");
    let line: serde_json::Value = serde_json::from_str(lines.trim()).expect("line");
    let decode = |field: &str| {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(line[field].as_str().expect("field"))
            .expect("base64");
        String::from_utf8(bytes).expect("text")
    };
    let request = decode("request");
    assert!(request.contains("Cookie: [redacted]"), "{request}");
    assert!(!request.contains("tok-5678"));
    assert!(!decode("response").contains(KEY));
    assert!(
        app.export_project(&Actor::Cli, &export, &options).is_err(),
        "the folder is not empty now"
    );

    // Import.
    let (copy, read) =
        Krypton::import_project(&Actor::Cli, &export, &dir.path().join("q"), None).expect("import");
    assert_eq!(read.project, "shop");
    let traffic = copy
        .search_traffic(&TrafficQuery::default())
        .expect("traffic");
    assert_eq!(traffic.len(), 1);
    let original = app.findings(&FindingQuery::default()).expect("findings");
    let imported = copy.findings(&FindingQuery::default()).expect("findings");
    assert_eq!(original.len(), imported.len());
    assert!(
        imported
            .iter()
            .all(|f| original.iter().any(|o| o.id == f.id))
    );
    assert_eq!(copy.scope().expect("scope").rules().len(), 1);
    assert_eq!(copy.overview().expect("overview").exchanges, 1);
}
