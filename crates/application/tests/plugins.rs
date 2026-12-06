//! A plugin runs as a passive check after a person installs it with the
//! permissions it asks for, and stops running if its file changes.

use std::path::PathBuf;
use std::time::Duration;

use krypton_application::{
    ClientOptions, Krypton, PluginPermission, SendRequest, default_client_options,
};
use krypton_domain::{Actor, FindingQuery};
use krypton_scope::{HostMatcher, ScopeRule};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const CHECK: &str = "plugin:debug-headers:debug-tooling";

fn example() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins/debug-headers")
}

fn options() -> ClientOptions {
    let mut options = default_client_options().expect("options");
    options.connect_timeout = Duration::from_secs(5);
    options.idle_timeout = Duration::from_secs(5);
    options
}

async fn serve() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let reply =
                    "HTTP/1.1 200 OK\r\nX-Debug-Token: 1a2b3c\r\nContent-Length: 2\r\n\r\nok";
                let _ = sock.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

async fn visit(app: &Krypton, port: u16, path: &str) {
    app.send_request(
        &Actor::Cli,
        SendRequest::new(
            format!("http://127.0.0.1:{port}"),
            format!("GET {path} HTTP/1.1\r\nHost: app\r\n\r\n").into_bytes(),
        ),
        &options(),
    )
    .await
    .expect("send");
}

fn seen(app: &Krypton) -> u64 {
    app.findings(&FindingQuery::default())
        .expect("findings")
        .iter()
        .find(|f| f.check == CHECK)
        .map_or(0, |f| f.count)
}

#[tokio::test]
async fn an_installed_plugin_reports_and_a_changed_one_stops() {
    let dir = tempfile::tempdir().expect("tempdir");
    let app = Krypton::init(dir.path(), "shop", &Actor::Cli).expect("init");
    app.add_scope_rule(
        &Actor::Cli,
        ScopeRule::include(HostMatcher::network("127.0.0.1").expect("ip")),
    )
    .expect("rule");
    let port = serve().await;

    let wanted = [PluginPermission::ResponseHead];
    let agent = Actor::Mcp(Some("agent".into()));
    assert!(app.install_plugin(&agent, &example(), &wanted).is_err());
    let err = app
        .install_plugin(&Actor::Cli, &example(), &[])
        .expect_err("permissions must be granted");
    assert!(err.to_string().contains("response-head"), "{err}");
    let info = app
        .install_plugin(&Actor::Cli, &example(), &wanted)
        .expect("install");
    assert_eq!(info.manifest.id, "debug-headers");
    assert!(info.enabled);

    visit(&app, port, "/a").await;
    let finding = app
        .findings(&FindingQuery::default())
        .expect("findings")
        .into_iter()
        .find(|f| f.check == CHECK)
        .expect("the plugin reported");
    assert_eq!(finding.location, "*");
    assert!(
        finding.evidence[0]
            .snippet
            .contains("x-debug-token: 1a2b3c")
    );

    app.set_plugin_enabled(&Actor::Cli, "debug-headers", false)
        .expect("disable");
    visit(&app, port, "/b").await;
    assert_eq!(seen(&app), 1, "a disabled plugin does not run");

    // Change the installed file: the plugin no longer runs.
    let installed = dir.path().join("plugins/debug-headers/plugin.wasm");
    let mut bytes = std::fs::read(&installed).expect("read");
    bytes.push(0);
    std::fs::write(&installed, bytes).expect("write");
    app.set_plugin_enabled(&Actor::Cli, "debug-headers", true)
        .expect("enable");
    visit(&app, port, "/c").await;
    assert_eq!(seen(&app), 1, "a changed plugin does not run");

    app.remove_plugin(&Actor::Cli, "debug-headers")
        .expect("remove");
    assert!(app.plugins().expect("list").is_empty());
    assert!(!dir.path().join("plugins/debug-headers").exists());
}
