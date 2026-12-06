use std::time::Duration;

use krypton_application::{
    AppError, ClientOptions, Krypton, McpSendPolicy, ResultOrder, ResultQuery,
    default_client_options,
};
use krypton_domain::{
    Actor, AttackType, AuditOutcome, IntruderSpec, JobLimits, JobStatus, PayloadSet, PayloadSource,
    Source,
};
use krypton_scope::{HostMatcher, ScopeRule};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn project() -> (tempfile::TempDir, Krypton) {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "intruder", &Actor::Cli).expect("init");
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::network("127.0.0.1").expect("ip")),
    )
    .expect("add rule");
    (dir, app)
}

fn options() -> ClientOptions {
    let mut options = default_client_options().expect("options");
    options.connect_timeout = Duration::from_secs(5);
    options.idle_timeout = Duration::from_secs(5);
    options
}

/// An origin that answers `/item?id=N` with 200 and `item N` for N below
/// 3, and 404 otherwise.
async fn origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut received = Vec::new();
                let mut buf = [0u8; 1024];
                while !received.ends_with(b"\r\n\r\n") {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => received.extend_from_slice(&buf[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&received);
                let id: u32 = head
                    .split("id=")
                    .nth(1)
                    .and_then(|rest| rest.split(' ').next())
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(99);
                let (status, body) = if id < 3 {
                    ("200 OK", format!("item {id}"))
                } else {
                    ("404 Not Found", "missing".to_string())
                };
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

fn spec(port: u16, from: i64, to: i64) -> IntruderSpec {
    IntruderSpec {
        target: format!("http://127.0.0.1:{port}"),
        template: "GET /item?id=§1§ HTTP/1.1\nHost: shop\n\n".into(),
        attack: AttackType::Sniper,
        payload_sets: vec![PayloadSet {
            source: PayloadSource::Numbers {
                from,
                to,
                step: 1,
                width: 0,
            },
            processors: Vec::new(),
        }],
        grep_match: vec!["ITEM".into()],
        grep_extract: vec![r"item (\d+)".into()],
        raw: false,
        role: None,
    }
}

fn fast() -> JobLimits {
    JobLimits {
        requests_per_second: 50.0,
        concurrency: 4,
        max_requests: 1000,
    }
}

#[tokio::test]
async fn an_attack_sends_every_request_and_records_results() {
    let (_dir, app) = project();
    let port = origin().await;
    let job = app
        .start_intruder(&Actor::Cli, "", &spec(port, 1, 5), fast(), options())
        .expect("start");
    let id = job.id();
    let finished = job.run().await.expect("run");
    assert_eq!(finished.status, JobStatus::Finished);
    assert_eq!((finished.total, finished.done, finished.errors), (5, 5, 0));
    assert!(finished.finished_at.is_some());

    let results = app
        .job_results(id, &ResultQuery::default())
        .expect("results");
    assert_eq!(results.len(), 5);
    let first = &results[0];
    assert_eq!(first.payloads, ["1"]);
    assert_eq!(first.status, Some(200));
    assert_eq!(first.matches, [true]);
    assert_eq!(first.extracts, [Some("1".to_string())]);
    assert_eq!(results[4].status, Some(404));
    assert_eq!(results[4].matches, [false]);

    let found = app
        .job_results(
            id,
            &ResultQuery {
                matched_only: true,
                order: ResultOrder::Seq,
                ..Default::default()
            },
        )
        .expect("matched");
    assert_eq!(found.len(), 2);

    // Every send is in history, tagged with the job.
    let exchange = app
        .exchange(first.exchange.expect("exchange"))
        .expect("stored");
    assert_eq!(exchange.source, Source::Intruder);
    assert_eq!(exchange.job, Some(id));

    // Audited at the start and end only.
    let log = app.audit_log(10, 0).expect("audit");
    let actions: Vec<_> = log.iter().map(|e| e.action.as_str()).collect();
    assert_eq!(actions[..2], ["intruder.finish", "intruder.start"]);
    assert!(
        log[0]
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("5 sent, 0 failed")
    );
    assert!(!actions.contains(&"intruder.send"));
}

#[tokio::test]
async fn out_of_scope_sends_are_refused_and_counted() {
    let (_dir, app) = project();
    let mut spec = spec(1, 1, 2);
    spec.target = "http://outside.test".into();
    let finished = app
        .start_intruder(&Actor::Cli, "outside", &spec, fast(), options())
        .expect("start")
        .run()
        .await
        .expect("run");
    assert_eq!((finished.done, finished.errors), (2, 2));
    let results = app
        .job_results(finished.id, &ResultQuery::default())
        .expect("results");
    assert!(
        results[0]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("out of scope")
    );
    let denied = app
        .audit_log(10, 0)
        .expect("audit")
        .into_iter()
        .filter(|e| e.action == "intruder.send" && e.outcome == AuditOutcome::Denied)
        .count();
    assert_eq!(denied, 2);
}

#[tokio::test]
async fn a_cancelled_job_stops_sending() {
    let (_dir, app) = project();
    let port = origin().await;
    let slow = JobLimits {
        requests_per_second: 5.0,
        concurrency: 1,
        max_requests: 1000,
    };
    let job = app
        .start_intruder(&Actor::Cli, "slow", &spec(port, 1, 200), slow, options())
        .expect("start");
    let id = job.id();
    let running = tokio::spawn(job.run());
    tokio::time::sleep(Duration::from_millis(500)).await;
    app.control_job(&Actor::Cli, id, JobStatus::Paused)
        .expect("pause");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let paused_at = app.job(id).expect("job").done;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(app.job(id).expect("job").done, paused_at);
    app.control_job(&Actor::Cli, id, JobStatus::Cancelled)
        .expect("cancel");
    let finished = running.await.expect("join").expect("run");
    assert_eq!(finished.status, JobStatus::Cancelled);
    assert!(finished.done < 200);
    assert!(
        app.control_job(&Actor::Cli, id, JobStatus::Running)
            .is_err()
    );
}

#[tokio::test]
async fn mcp_jobs_need_the_send_policy_and_get_tight_limits() {
    let (_dir, app) = project();
    let mcp = Actor::Mcp(Some("agent".into()));
    let err = app
        .start_intruder(&mcp, "", &spec(1, 1, 2), fast(), options())
        .err()
        .expect("refused");
    assert!(matches!(err, AppError::NotPermitted(_)));

    app.set_mcp_send_policy(&Actor::Cli, McpSendPolicy::InScope)
        .expect("policy");
    let job = app
        .start_intruder(&mcp, "", &spec(1, 1, 900), fast(), options())
        .expect("start");
    let limits = job.record().limits;
    assert_eq!(limits.requests_per_second, 2.0);
    assert_eq!(limits.concurrency, 1);
    assert_eq!(job.record().total, 500);
}

#[test]
fn bad_attacks_are_refused_before_starting() {
    let (_dir, app) = project();
    let mut bad = spec(1, 1, 2);
    bad.template = "GET / HTTP/1.1\n\n".into();
    assert!(
        app.start_intruder(&Actor::Cli, "", &bad, fast(), options())
            .is_err()
    );
    let zero = JobLimits {
        requests_per_second: 0.0,
        ..fast()
    };
    assert!(
        app.start_intruder(&Actor::Cli, "", &spec(1, 1, 2), zero, options())
            .is_err()
    );
    assert!(app.jobs(10).expect("jobs").is_empty());
}
