//! The agent workflow: an MCP client proposes a plan, only a person can
//! approve it, the client runs it within its budget, and hypotheses stay
//! apart from findings until a person promotes them.

use std::time::Duration;

use krypton_application::{
    ClientOptions, Krypton, McpSendPolicy, NewHypothesis, NewPlan, SendRequest,
    default_client_options,
};
use krypton_domain::{
    Actor, FindingStatus, HypothesisStatus, JobStatus, PlanBudget, PlanStatus, PlanStep, ScanSpec,
    Severity,
};
use krypton_scope::{HostMatcher, ScopeRule};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn options() -> ClientOptions {
    let mut options = default_client_options().expect("options");
    options.connect_timeout = Duration::from_secs(5);
    options.idle_timeout = Duration::from_secs(5);
    options
}

/// Echoes the query into an HTML page, unencoded.
async fn serve() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut received = Vec::new();
                let mut buf = [0u8; 4096];
                while !received.ends_with(b"\r\n\r\n") {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => received.extend_from_slice(&buf[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&received);
                let target = head.split(' ').nth(1).unwrap_or("/");
                let url = url::Url::parse(&format!("http://app{target}")).expect("url");
                let value: String = url.query_pairs().map(|(_, v)| v.into_owned()).collect();
                let body = format!("<p>{value}</p>");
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

fn agent() -> Actor {
    Actor::Mcp(Some("test-agent".into()))
}

#[tokio::test]
async fn an_agent_runs_only_what_a_person_approved() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "agent", &Actor::Cli).expect("init");
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::network("127.0.0.1").expect("ip")),
    )
    .expect("rule");
    let port = serve().await;
    let captured = app
        .send_request(
            &Actor::Cli,
            SendRequest::new(
                format!("http://127.0.0.1:{port}"),
                b"GET /item?id=1 HTTP/1.1\r\nHost: app\r\n\r\n".to_vec(),
            ),
            &options(),
        )
        .await
        .expect("send");

    // The summary points at the identifier parameter.
    let summary = app.surface_summary().expect("summary");
    let host = &summary.hosts[0];
    assert_eq!(host.endpoints, 1);
    assert!(
        host.leads[0]
            .reasons
            .iter()
            .any(|r| r.starts_with("object identifier"))
    );

    // MCP sends are off, and an MCP client cannot scan by itself.
    assert_eq!(app.mcp_send_policy().expect("policy"), McpSendPolicy::Off);
    let spec = ScanSpec {
        exchanges: vec![captured.id],
        checks: vec!["reflected-xss".into()],
        include_unsafe: false,
        role: None,
    };
    assert!(
        app.start_scan(&agent(), "", &spec, Default::default(), options())
            .is_err()
    );

    let proposed = app
        .propose_plan(
            &agent(),
            NewPlan {
                title: "Check the item page for XSS".into(),
                rationale: "The id is echoed into the page.".into(),
                steps: vec![PlanStep::Scan { spec: spec.clone() }],
                budget: PlanBudget {
                    max_requests: 3,
                    requests_per_second: 20.0,
                    concurrency: 2,
                    hours: 1,
                },
            },
        )
        .expect("propose");
    let id = proposed.plan.id;
    assert_eq!(proposed.plan.status, PlanStatus::Proposed);
    assert!(
        app.run_plan_step(&agent(), id, 0, options()).is_err(),
        "not approved yet"
    );
    assert!(
        app.decide_plan(&agent(), id, true).is_err(),
        "an agent cannot approve"
    );
    let plan_actor = Actor::Plan {
        plan: id,
        client: Some("test-agent".into()),
    };
    assert!(
        app.decide_plan(&plan_actor, id, true).is_err(),
        "nor can a plan"
    );
    assert!(
        app.set_mcp_send_policy(&plan_actor, McpSendPolicy::InScope)
            .is_err()
    );

    app.decide_plan(&Actor::Cli, id, true).expect("approve");
    let job = app
        .run_plan_step(&agent(), id, 0, options())
        .expect("run step");
    assert_eq!(job.record().limits.max_requests, 3);
    assert!(job.record().actor.starts_with(&format!("plan:{id}")));
    let finished = job.run().await.expect("job");
    assert_eq!(finished.status, JobStatus::Finished);
    assert!(finished.done <= 3);

    let view = app.plan(id).expect("plan");
    assert_eq!(view.used_requests, finished.done);
    assert!(view.pending_steps.is_empty());
    assert!(
        app.run_plan_step(&agent(), id, 0, options()).is_err(),
        "each step runs once"
    );
    let found = app
        .findings(&Default::default())
        .expect("findings")
        .into_iter()
        .any(|f| f.check == "reflected-xss");
    assert!(found, "the approved scan found the reflection");

    // Hypotheses stay apart until a person promotes them.
    let h = app
        .record_hypothesis(
            &agent(),
            NewHypothesis {
                title: "Items of other users are readable".into(),
                class: "IDOR".into(),
                host: "127.0.0.1".into(),
                location: "GET /item".into(),
                reasoning: "The id is sequential.".into(),
                evidence: vec![captured.id],
            },
        )
        .expect("record");
    assert_eq!(h.class, "idor");
    let h = app
        .update_hypothesis(
            &agent(),
            h.id,
            Some(HypothesisStatus::Supported),
            Vec::new(),
            Some("id=2 returned another item".into()),
        )
        .expect("update");
    assert_eq!(h.status, HypothesisStatus::Supported);
    assert!(
        app.update_hypothesis(
            &agent(),
            h.id,
            Some(HypothesisStatus::Promoted),
            Vec::new(),
            None
        )
        .is_err()
    );
    assert!(
        app.promote_hypothesis(&agent(), h.id, Severity::High)
            .is_err()
    );
    let finding = app
        .promote_hypothesis(&Actor::Cli, h.id, Severity::High)
        .expect("promote");
    assert_eq!(finding.check, "manual:idor");
    assert_eq!(finding.status, FindingStatus::Confirmed);
    assert_eq!(
        app.hypothesis(h.id).expect("hypothesis").finding,
        Some(finding.id)
    );
}
