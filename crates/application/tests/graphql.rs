//! A GraphQL run reads the schema and sends an operation for each field;
//! the scan then finds an injectable argument among the variables, and
//! introspection being on is reported.

use std::time::Duration;

use krypton_application::{ClientOptions, Krypton, ResultQuery, default_client_options};
use krypton_domain::{Actor, FindingQuery, GraphqlSpec, JobLimits, ScanSpec, TrafficQuery};
use krypton_scope::{HostMatcher, ScopeRule};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn named(kind: &str, name: &str) -> Value {
    json!({ "kind": kind, "name": name, "ofType": null })
}

fn schema() -> Value {
    json!({ "data": { "__schema": {
        "queryType": { "name": "Query" },
        "mutationType": null,
        "types": [
            { "kind": "OBJECT", "name": "Query", "fields": [
                { "name": "user", "args": [
                    { "name": "id", "type": { "kind": "NON_NULL", "name": null, "ofType": named("SCALAR", "ID") } }
                ], "type": named("OBJECT", "User") },
                { "name": "version", "args": [], "type": named("SCALAR", "String") }
            ]},
            { "kind": "OBJECT", "name": "User", "fields": [
                { "name": "id", "args": [], "type": named("SCALAR", "ID") },
                { "name": "name", "args": [], "type": named("SCALAR", "String") }
            ]}
        ]
    }}})
}

/// `user(id)` puts the id in an SQL string; anything else answers
/// normally.
fn answer(body: &str) -> String {
    let Ok(request) = serde_json::from_str::<Value>(body) else {
        return json!({ "errors": [{ "message": "bad request" }] }).to_string();
    };
    let query = request["query"].as_str().unwrap_or_default();
    if query.contains("__schema") {
        return schema().to_string();
    }
    if query.contains("user(") {
        let id = request["variables"]["id"].as_str().unwrap_or_default();
        if id.matches('\'').count() % 2 == 1 {
            return json!({ "errors": [{ "message": "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version" }] }).to_string();
        }
        return json!({ "data": { "user": { "id": id, "name": "ann" } } }).to_string();
    }
    json!({ "data": { "version": "1.0" } }).to_string()
}

async fn serve() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut received = Vec::new();
                let mut buf = [0u8; 8192];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => received.extend_from_slice(&buf[..n]),
                    }
                    let text = String::from_utf8_lossy(&received);
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length: usize = text
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if received.len() >= end + 4 + length {
                            break;
                        }
                    }
                }
                let text = String::from_utf8_lossy(&received).into_owned();
                let body = text
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b)
                    .unwrap_or_default();
                let reply = answer(body);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{reply}",
                    reply.len()
                );
                let _ = sock.write_all(response.as_bytes()).await;
            });
        }
    });
    port
}

fn options() -> ClientOptions {
    let mut options = default_client_options().expect("options");
    options.idle_timeout = Duration::from_secs(5);
    options
}

#[tokio::test]
async fn operations_from_the_schema_are_scanned() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "graphql", &Actor::Cli).expect("init");
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::network("127.0.0.1").expect("ip")),
    )
    .expect("rule");
    let port = serve().await;
    let limits = JobLimits {
        requests_per_second: 50.0,
        concurrency: 4,
        max_requests: 5000,
    };
    let spec = GraphqlSpec {
        url: format!("http://127.0.0.1:{port}/graphql"),
        include_mutations: false,
        role: None,
    };
    assert!(
        app.start_graphql(&Actor::Mcp(None), "", &spec, limits, options())
            .is_err()
    );
    let job = app
        .start_graphql(&Actor::Cli, "", &spec, limits, options())
        .expect("start")
        .run()
        .await
        .expect("run");
    let sent: Vec<String> = app
        .job_results(job.id, &ResultQuery::default())
        .expect("results")
        .into_iter()
        .map(|r| r.payloads[0].clone())
        .collect();
    assert_eq!(sent, ["introspection", "krypton_user", "krypton_version"]);

    // Without unsafe methods: GraphQL reads are scanned all the same.
    let candidates = app
        .candidate_requests(
            &TrafficQuery {
                limit: 100,
                ..Default::default()
            },
            false,
        )
        .expect("candidates");
    assert_eq!(candidates.len(), 3, "each operation is its own request");
    let scan = ScanSpec {
        exchanges: candidates.iter().map(|r| r.id).collect(),
        checks: vec!["sql-injection-error".into()],
        include_unsafe: false,
        role: None,
    };
    app.start_scan(&Actor::Cli, "", &scan, limits, options())
        .expect("scan")
        .run()
        .await
        .expect("run scan");
    let mut found: Vec<String> = app
        .findings(&FindingQuery::default())
        .expect("findings")
        .into_iter()
        .filter(|f| f.check == "sql-injection-error" || f.check.starts_with("graphql-"))
        .map(|f| format!("{} {}", f.check, f.detail))
        .collect();
    found.sort();
    assert_eq!(
        found,
        [
            "graphql-introspection /graphql",
            "sql-injection-error JSON:variables.id"
        ]
    );
}
