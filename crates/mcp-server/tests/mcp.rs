use std::time::Duration;

use krypton_application::Krypton;
use krypton_domain::Actor;
use krypton_mcp_server::{McpServer, SUPPORTED_PROTOCOL_VERSIONS};
use krypton_proxy::{CapturedExchange, CapturedMessage, CapturedWsMessage, WsDirection};
use krypton_scope::{HostMatcher, ScopeRule};
use serde_json::{Value, json};

fn setup() -> (tempfile::TempDir, Krypton, McpServer) {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "mcp-test", &Actor::Cli).expect("init");
    let request = b"GET http://shop.test/cart HTTP/1.1\r\nHost: shop.test\r\nAuthorization: Bearer abc\r\n\r\n";
    app.capture_sink().record(CapturedExchange {
        id: uuid::Uuid::new_v4(),
        started_at: time::OffsetDateTime::now_utc(),
        duration: Duration::from_millis(3),
        method: "GET".into(),
        target: "http://shop.test/cart".into(),
        host: "shop.test".into(),
        port: 80,
        protocol: "HTTP/1.1".into(),
        request: CapturedMessage {
            bytes: request.to_vec(),
            total_len: request.len() as u64,
            truncated: false,
        },
        original_request: None,
        original_response: None,
        rewrites: Vec::new(),
        response: None,
        status: None,
        error: Some("upstream timed out".into()),
        tunnel: false,
    });
    let server = McpServer::new(app.clone());
    (dir, app, server)
}

fn rpc(server: &mut McpServer, message: Value) -> Value {
    let reply = server
        .handle_line(&message.to_string())
        .expect("a request gets a reply");
    serde_json::from_str(&reply).expect("reply is JSON")
}

fn call(server: &mut McpServer, name: &str, arguments: Value) -> Value {
    let reply = rpc(
        server,
        json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": { "name": name, "arguments": arguments } }),
    );
    reply["result"].clone()
}

#[test]
fn initialize_negotiates_version_and_names_the_client() {
    let (_dir, app, mut server) = setup();
    let reply = rpc(
        &mut server,
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "claude-code", "version": "1" } }
        }),
    );
    assert_eq!(reply["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(reply["result"]["serverInfo"]["name"], "krypton");
    assert!(reply["result"]["capabilities"]["tools"].is_object());

    let old = rpc(
        &mut server,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "initialize", "params": { "protocolVersion": "1999-01-01" } }),
    );
    assert_eq!(
        old["result"]["protocolVersion"],
        SUPPORTED_PROTOCOL_VERSIONS[0]
    );

    // The client name from the first initialize was replaced by the second,
    // which sent none.
    call(&mut server, "get_scope", json!({}));
    assert_eq!(app.audit_log(1, 0).expect("audit")[0].actor, "mcp");
}

#[test]
fn notifications_get_no_reply_and_bad_input_gets_errors() {
    let (_dir, _app, mut server) = setup();
    assert!(
        server
            .handle_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .is_none()
    );

    let parse: Value =
        serde_json::from_str(&server.handle_line("{nope").expect("reply")).expect("json");
    assert_eq!(parse["error"]["code"], -32700);

    let batch = rpc(
        &mut server,
        json!([{ "jsonrpc": "2.0", "id": 1, "method": "ping" }]),
    );
    assert_eq!(batch["error"]["code"], -32600);

    let version = rpc(
        &mut server,
        json!({ "jsonrpc": "1.0", "id": 1, "method": "ping" }),
    );
    assert_eq!(version["error"]["code"], -32600);

    let unknown = rpc(
        &mut server,
        json!({ "jsonrpc": "2.0", "id": "a", "method": "resources/list" }),
    );
    assert_eq!(unknown["error"]["code"], -32601);
    assert_eq!(unknown["id"], "a");

    let ping = rpc(
        &mut server,
        json!({ "jsonrpc": "2.0", "id": 3, "method": "ping" }),
    );
    assert_eq!(ping["result"], json!({}));
}

#[test]
fn tools_are_listed_with_schemas() {
    let (_dir, _app, mut server) = setup();
    let reply = rpc(
        &mut server,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
    );
    let tools = reply["result"]["tools"].as_array().expect("tools");
    let names: Vec<_> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("name"))
        .collect();
    assert_eq!(
        names,
        [
            "get_project_overview",
            "get_scope",
            "validate_target",
            "search_traffic",
            "get_recent_traffic",
            "get_request",
            "get_response",
            "list_endpoints",
            "get_endpoint",
            "compare_exchanges",
            "get_websocket_messages",
            "send_request",
            "replay_exchange",
            "get_agent_policy",
            "get_surface_summary",
            "list_findings",
            "get_finding",
            "run_passive_checks",
            "record_hypothesis",
            "update_hypothesis",
            "list_hypotheses",
            "propose_test_plan",
            "list_test_plans",
            "run_plan_step",
            "generate_report",
            "get_job"
        ]
    );
    for tool in tools {
        assert_eq!(tool["inputSchema"]["type"], "object");
        let name = tool["name"].as_str().expect("name");
        let sends = matches!(name, "send_request" | "replay_exchange" | "run_plan_step");
        let records = matches!(
            name,
            "run_passive_checks" | "record_hypothesis" | "update_hypothesis" | "propose_test_plan"
        );
        assert_eq!(
            tool["annotations"]["readOnlyHint"],
            !sends && !records,
            "{name}"
        );
        assert_eq!(tool["annotations"]["openWorldHint"], sends, "{name}");
    }
}

#[test]
fn traffic_tools_return_structured_redacted_results() {
    let (_dir, _app, mut server) = setup();

    let recent = call(&mut server, "get_recent_traffic", json!({}));
    assert_eq!(recent["isError"], false);
    let exchanges = recent["structuredContent"]["exchanges"]
        .as_array()
        .expect("list");
    assert_eq!(exchanges.len(), 1);
    assert_eq!(exchanges[0]["url"], "http://shop.test/cart");
    assert_eq!(exchanges[0]["error"], "upstream timed out");
    let id = exchanges[0]["id"].as_str().expect("id").to_string();

    let found = call(
        &mut server,
        "search_traffic",
        json!({ "url_contains": "CART", "limit": 1 }),
    );
    assert_eq!(
        found["structuredContent"]["exchanges"]
            .as_array()
            .expect("list")
            .len(),
        1
    );
    // The only match is on this page, so there is no next page.
    assert!(found["structuredContent"]["next_offset"].is_null());
    let none = call(
        &mut server,
        "search_traffic",
        json!({ "in_scope_only": true }),
    );
    assert!(
        none["structuredContent"]["exchanges"]
            .as_array()
            .expect("list")
            .is_empty()
    );

    let request = call(&mut server, "get_request", json!({ "exchange_id": id }));
    let content = request["structuredContent"]["content"]
        .as_str()
        .expect("content");
    assert!(content.contains("Authorization: [redacted]"));
    assert!(!content.contains("Bearer abc"));
    assert_eq!(request["structuredContent"]["redacted_headers"], 1);
    assert!(
        request["structuredContent"]["notice"]
            .as_str()
            .expect("notice")
            .contains("untrusted")
    );

    let response = call(&mut server, "get_response", json!({ "exchange_id": id }));
    assert_eq!(response["structuredContent"]["present"], false);
}

#[test]
fn scope_tools_explain_decisions() {
    let (_dir, app, mut server) = setup();
    let rule = ScopeRule::include(HostMatcher::exact("shop.test").expect("host"));
    app.add_scope_rule(&Actor::Cli, rule).expect("add");

    let scope = call(&mut server, "get_scope", json!({}));
    assert_eq!(scope["structuredContent"]["version"], 1);
    assert!(
        scope["structuredContent"]["rules"][0]["description"]
            .as_str()
            .expect("description")
            .contains("shop.test")
    );

    let inside = call(
        &mut server,
        "validate_target",
        json!({ "url": "http://shop.test/x" }),
    );
    assert_eq!(inside["structuredContent"]["verdict"], "in_scope");

    let redirect = call(
        &mut server,
        "validate_target",
        json!({ "url": "https://elsewhere.test/", "redirect_from": "http://shop.test/login" }),
    );
    assert_eq!(redirect["structuredContent"]["verdict"], "not_included");
}

#[test]
fn tool_errors_are_reported_and_audited() {
    let (_dir, app, mut server) = setup();

    let bad_id = call(&mut server, "get_request", json!({ "exchange_id": "nope" }));
    assert_eq!(bad_id["isError"], true);

    let extra = call(&mut server, "get_scope", json!({ "surprise": 1 }));
    assert_eq!(extra["isError"], true);

    let bad_url = call(&mut server, "validate_target", json!({ "url": "ftp://x/" }));
    assert_eq!(bad_url["isError"], true);

    let unknown = rpc(
        &mut server,
        json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": { "name": "run_shell" } }),
    );
    assert_eq!(unknown["error"]["code"], -32602);

    let log = app.audit_log(10, 0).expect("audit");
    let actions: Vec<_> = log
        .iter()
        .map(|e| (e.action.as_str(), e.outcome.as_str()))
        .collect();
    assert_eq!(
        &actions[..3],
        &[
            ("mcp.validate_target", "failed"),
            ("mcp.get_scope", "failed"),
            ("mcp.get_request", "failed"),
        ]
    );
    assert_eq!(log[0].target.as_deref(), Some("ftp://x/"));
}

#[test]
fn paging_reports_next_offset_only_when_more_exist() {
    let (_dir, app, mut server) = setup();
    // setup() captured one exchange; add two more.
    let sink = app.capture_sink();
    for path in ["/a", "/b"] {
        let request = format!("GET http://shop.test{path} HTTP/1.1\r\n\r\n").into_bytes();
        sink.record(CapturedExchange {
            id: uuid::Uuid::new_v4(),
            started_at: time::OffsetDateTime::now_utc(),
            duration: Duration::from_millis(1),
            method: "GET".into(),
            target: format!("http://shop.test{path}"),
            host: "shop.test".into(),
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
            response: None,
            status: Some(200),
            error: None,
            tunnel: false,
        });
    }

    let first = call(&mut server, "search_traffic", json!({ "limit": 2 }));
    assert_eq!(first["structuredContent"]["next_offset"], 2);
    let last = call(
        &mut server,
        "search_traffic",
        json!({ "limit": 2, "offset": 2 }),
    );
    assert_eq!(
        last["structuredContent"]["exchanges"]
            .as_array()
            .expect("list")
            .len(),
        1
    );
    assert!(last["structuredContent"]["next_offset"].is_null());

    let exact = call(&mut server, "get_recent_traffic", json!({ "limit": 3 }));
    assert!(exact["structuredContent"]["next_offset"].is_null());
    let recent_page = call(
        &mut server,
        "get_recent_traffic",
        json!({ "limit": 1, "offset": 1 }),
    );
    assert_eq!(recent_page["structuredContent"]["next_offset"], 2);
}

#[test]
fn out_of_range_arguments_are_rejected() {
    let (_dir, _app, mut server) = setup();
    for (tool, args) in [
        ("search_traffic", json!({ "limit": 500 })),
        ("search_traffic", json!({ "limit": 0 })),
        ("search_traffic", json!({ "status": 42 })),
        ("get_recent_traffic", json!({ "limit": 0 })),
    ] {
        let result = call(&mut server, tool, args.clone());
        assert_eq!(result["isError"], true, "{tool} {args}");
    }
}

#[test]
fn audit_entries_record_filters_and_verdicts() {
    let (_dir, app, mut server) = setup();
    let rule = ScopeRule::include(HostMatcher::exact("shop.test").expect("host"));
    app.add_scope_rule(&Actor::Cli, rule).expect("add");

    call(
        &mut server,
        "search_traffic",
        json!({ "host": "shop.test", "limit": 5 }),
    );
    let search = app.audit_log(1, 0).expect("audit").remove(0);
    let detail = search.detail.expect("detail");
    assert!(
        detail.contains("shop.test") && detail.contains("\"limit\":5"),
        "{detail}"
    );

    call(
        &mut server,
        "validate_target",
        json!({ "url": "https://other.test/", "redirect_from": "http://shop.test/" }),
    );
    let check = app.audit_log(1, 0).expect("audit").remove(0);
    assert_eq!(
        check.detail.as_deref(),
        Some("not_included: https://other.test:443/, redirect from http://shop.test/")
    );
}

/// A plain HTTP origin on localhost that answers every request with 200.
fn local_origin() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            let mut received = Vec::new();
            let mut buf = [0u8; 1024];
            while !received.ends_with(b"\r\n\r\n") {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => received.extend_from_slice(&buf[..n]),
                }
            }
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nSet-Cookie: s=secret\r\nContent-Length: 5\r\n\r\nhello",
            );
        }
    });
    port
}

#[test]
fn sending_needs_a_person_to_allow_it_and_stays_in_scope() {
    let (_dir, app, mut server) = setup();
    let port = local_origin();
    let rule = ScopeRule::include(HostMatcher::network("127.0.0.1").expect("ip"));
    app.add_scope_rule(&Actor::Cli, rule).expect("add");
    // Bare LF line endings, as a model would often write them.
    let args = json!({
        "target": format!("http://127.0.0.1:{port}"),
        "request": "GET /hi HTTP/1.1\nHost: local\n\n"
    });

    let refused = call(&mut server, "send_request", args.clone());
    assert_eq!(refused["isError"], true);
    let text = refused["content"][0]["text"].as_str().expect("text");
    assert!(text.contains("mcp-send"), "{text}");

    app.set_mcp_send_policy(&Actor::Cli, krypton_application::McpSendPolicy::InScope)
        .expect("allow");
    let result = call(&mut server, "send_request", args);
    assert_eq!(result["isError"], false, "{result}");
    let content = &result["structuredContent"];
    assert_eq!(content["exchange"]["status"], 200);
    assert_eq!(content["exchange"]["source"], "mcp");
    let response = content["response"]["content"].as_str().expect("response");
    assert!(response.ends_with("hello"));
    assert!(response.contains("Set-Cookie: [redacted]"));
    assert_eq!(content["sends_remaining_this_session"], 99);

    let id = content["exchange"]["id"].as_str().expect("id").to_string();
    let replayed = call(&mut server, "replay_exchange", json!({ "exchange_id": id }));
    assert_eq!(replayed["isError"], false, "{replayed}");
    assert_eq!(replayed["structuredContent"]["parent_exchange_id"], id);

    let outside = call(
        &mut server,
        "send_request",
        json!({ "target": "http://127.0.0.2:9", "request": "GET / HTTP/1.1\r\n\r\n" }),
    );
    assert_eq!(outside["isError"], true);
    assert!(
        outside["content"][0]["text"]
            .as_str()
            .expect("text")
            .contains("out of scope")
    );
}

#[test]
fn websocket_messages_are_listed_in_order_and_audited() {
    let (_dir, app, mut server) = setup();
    let id = uuid::Uuid::new_v4();
    let request = b"GET http://shop.test/live HTTP/1.1\r\nHost: shop.test\r\n\r\n";
    let sink = app.capture_sink();
    sink.record(CapturedExchange {
        id,
        started_at: time::OffsetDateTime::now_utc(),
        duration: Duration::from_millis(1),
        method: "GET".into(),
        target: "http://shop.test/live".into(),
        host: "shop.test".into(),
        port: 80,
        protocol: "HTTP/1.1".into(),
        request: CapturedMessage {
            total_len: request.len() as u64,
            bytes: request.to_vec(),
            truncated: false,
        },
        original_request: None,
        original_response: None,
        rewrites: Vec::new(),
        response: None,
        status: Some(101),
        error: None,
        tunnel: false,
    });
    let payloads: [(&[u8], u8); 3] = [(b"hello", 1), (&[0xff, 0x00], 2), (b"bye", 1)];
    for (seq, (payload, opcode)) in payloads.into_iter().enumerate() {
        sink.record_ws(CapturedWsMessage {
            exchange: id,
            seq: seq as u64,
            direction: if seq == 1 {
                WsDirection::ServerToClient
            } else {
                WsDirection::ClientToServer
            },
            opcode,
            payload: payload.to_vec(),
            size: payload.len() as u64,
            truncated: false,
            compressed: false,
            injected: false,
            at: time::OffsetDateTime::now_utc(),
        });
    }

    let first = call(
        &mut server,
        "get_websocket_messages",
        json!({ "exchange_id": id.to_string(), "limit": 2 }),
    );
    let page = &first["structuredContent"];
    assert_eq!(page["next_offset"], 2);
    assert!(page["notice"].is_string());
    let messages = page["messages"].as_array().expect("list");
    assert_eq!(
        (
            messages[0]["kind"].as_str(),
            messages[0]["content"].as_str()
        ),
        (Some("text"), Some("hello"))
    );
    assert_eq!(messages[1]["direction"], "server_to_client");
    assert_eq!(
        (
            messages[1]["encoding"].as_str(),
            messages[1]["content"].as_str()
        ),
        (Some("base64"), Some("/wA="))
    );

    let rest = call(
        &mut server,
        "get_websocket_messages",
        json!({ "exchange_id": id.to_string(), "offset": 2 }),
    );
    assert_eq!(rest["structuredContent"]["messages"][0]["content"], "bye");
    assert!(rest["structuredContent"]["next_offset"].is_null());

    let entry = app.audit_log(1, 0).expect("audit").remove(0);
    assert_eq!(entry.action, "mcp.get_websocket_messages");
    assert_eq!(entry.target.as_deref(), Some(id.to_string().as_str()));
}

#[test]
fn endpoints_are_listed_and_detailed() {
    let (_dir, app, mut server) = setup();
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::exact("shop.test").expect("host")),
    )
    .expect("scope");

    let list = call(&mut server, "list_endpoints", json!({}));
    assert_eq!(list["isError"], false);
    let page = &list["structuredContent"];
    assert_eq!(page["total"], 1);
    assert!(page["next_offset"].is_null());
    let endpoint = &page["endpoints"][0];
    assert_eq!(endpoint["origin"], "http://shop.test");
    assert_eq!(
        (endpoint["method"].as_str(), endpoint["path"].as_str()),
        (Some("GET"), Some("/cart"))
    );
    assert_eq!(endpoint["in_scope"], true);

    let id = endpoint["endpoint_id"].clone();
    let detail = call(&mut server, "get_endpoint", json!({ "endpoint_id": id }));
    let detail = &detail["structuredContent"];
    assert_eq!(detail["sample_urls"][0], "http://shop.test/cart");
    assert!(detail["notice"].is_string());
    assert!(detail["scope_explanation"].is_string());

    let missing = call(&mut server, "get_endpoint", json!({ "endpoint_id": 999 }));
    assert_eq!(missing["isError"], true);
    let entry = app.audit_log(1, 0).expect("audit").remove(0);
    assert_eq!(entry.action, "mcp.get_endpoint");
    assert_eq!(entry.target.as_deref(), Some("endpoint 999"));
}

#[test]
fn exchanges_can_be_compared_with_secrets_redacted() {
    let (_dir, app, mut server) = setup();
    let ids: Vec<String> = ["/a", "/b"]
        .iter()
        .map(|path| {
            let id = uuid::Uuid::new_v4();
            let request = format!(
                "GET http://shop.test{path} HTTP/1.1\r\nHost: shop.test\r\nCookie: s={path}\r\n\r\n"
            );
            app.capture_sink().record(CapturedExchange {
                id,
                started_at: time::OffsetDateTime::now_utc(),
                duration: Duration::from_millis(1),
                method: "GET".into(),
                target: format!("http://shop.test{path}"),
                host: "shop.test".into(),
                port: 80,
                protocol: "HTTP/1.1".into(),
                request: CapturedMessage {
                    total_len: request.len() as u64,
                    bytes: request.into_bytes(),
                    truncated: false,
                },
                original_request: None,
                original_response: None,
                rewrites: Vec::new(),
                response: None,
                status: None,
                error: None,
                tunnel: false,
            });
            id.to_string()
        })
        .collect();

    let result = call(
        &mut server,
        "compare_exchanges",
        json!({ "left_exchange_id": ids[0], "right_exchange_id": ids[1], "part": "request" }),
    );
    let c = &result["structuredContent"];
    assert_eq!(c["identical"], false);
    assert_eq!(
        c["changed"], 1,
        "only the request line; cookies are redacted"
    );
    assert_eq!(c["redacted_headers"], 2);
    assert_eq!(
        c["differences"][0]["right"],
        "GET http://shop.test/b HTTP/1.1"
    );
    assert!(c["notice"].is_string());

    let missing = call(
        &mut server,
        "compare_exchanges",
        json!({ "left_exchange_id": ids[0], "right_exchange_id": ids[1] }),
    );
    assert_eq!(missing["isError"], true, "these exchanges have no response");
}

#[test]
fn an_agent_proposes_and_a_person_approves() {
    let (_dir, app, mut server) = setup();
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::exact("shop.test").expect("host")),
    )
    .expect("rule");

    let policy = call(&mut server, "get_agent_policy", json!({}));
    let policy = &policy["structuredContent"];
    assert_eq!(policy["single_sends"], "off");
    assert_eq!(policy["approved_plans"], json!([]));

    let summary = call(&mut server, "get_surface_summary", json!({}));
    assert_eq!(summary["isError"], false);

    let proposed = call(
        &mut server,
        "propose_test_plan",
        json!({
            "title": "Crawl the shop",
            "rationale": "Only the cart is known so far.",
            "steps": [{ "kind": "crawl", "spec": { "seeds": ["http://shop.test/"], "max_depth": 2 } }],
            "budget": { "max_requests": 50, "requests_per_second": 2, "concurrency": 1, "hours": 1 }
        }),
    );
    assert_eq!(proposed["isError"], false, "{proposed}");
    let id = proposed["structuredContent"]["id"]
        .as_str()
        .expect("plan id")
        .to_string();
    assert_eq!(proposed["structuredContent"]["status"], "proposed");

    // Out-of-scope seeds are refused before anyone is asked.
    let outside = call(
        &mut server,
        "propose_test_plan",
        json!({
            "title": "Crawl elsewhere",
            "rationale": "x",
            "steps": [{ "kind": "crawl", "spec": { "seeds": ["http://other.test/"] } }],
            "budget": { "max_requests": 5, "requests_per_second": 1, "concurrency": 1, "hours": 1 }
        }),
    );
    assert_eq!(outside["isError"], true);

    let early = call(
        &mut server,
        "run_plan_step",
        json!({ "plan_id": id, "step": 0 }),
    );
    assert_eq!(early["isError"], true);
    assert!(
        early["content"][0]["text"]
            .as_str()
            .expect("text")
            .contains("not approved")
    );

    let hypothesis = call(
        &mut server,
        "record_hypothesis",
        json!({
            "title": "Cart ids are guessable",
            "class": "idor",
            "host": "shop.test",
            "location": "GET /cart",
            "reasoning": "The cart has no id but the session may be shared."
        }),
    );
    assert_eq!(hypothesis["isError"], false);
    let promoted = call(
        &mut server,
        "update_hypothesis",
        json!({ "hypothesis_id": hypothesis["structuredContent"]["id"], "status": "promoted" }),
    );
    assert_eq!(promoted["isError"], true, "the enum has no promoted");

    let log = app.audit_log(50, 0).expect("audit");
    assert!(log.iter().any(|e| e.action == "mcp.propose_test_plan"));
    assert!(log.iter().any(|e| e.action == "plan.propose"));
    assert!(
        log.iter()
            .any(|e| e.action == "plan.run_step"
                && e.outcome == krypton_domain::AuditOutcome::Denied)
    );
}
