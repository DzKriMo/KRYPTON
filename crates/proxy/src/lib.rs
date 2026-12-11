//! Local HTTP/1.x proxy that records every exchange it forwards.
//!
//! What it does today:
//!
//! * Plain HTTP requests in absolute form (`GET http://host/path`) are
//!   forwarded to the origin and both directions are captured.
//! * `CONNECT` requests are intercepted when an [`Interceptor`] is set and
//!   the [`InterceptPolicy`] allows the host: the proxy terminates TLS with
//!   a certificate from the local CA, forwards each request over a new
//!   verified TLS connection and records it like any other. Otherwise the
//!   tunnel is blind: recorded, but its contents are not. See
//!   `docs/architecture/tls-trust-model.md`.
//! * Protocol upgrades (`101 Switching Protocols`, for example WebSocket)
//!   are recorded up to the handshake and then relayed untouched.
//!
//! The proxy never decides scope. It captures everything it is sent and
//! leaves classification to whoever implements [`CaptureSink`].

mod auth;
mod capture;
pub mod client;
mod connection;
mod h2race;
mod h2relay;
mod hold;
mod io;
mod origin;
mod rewrite;
mod stream;
mod upstream;
mod ws;

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

pub use capture::{CaptureSink, CapturedExchange, CapturedMessage, CapturedWsMessage, WsDirection};
pub use hold::{
    DEFAULT_HOLD_TIMEOUT, HeldKind, HeldRequest, HoldController, HoldDecision, HoldPolicy,
    MAX_HOLD_BYTES,
};
pub use krypton_tls::Interceptor;
pub use rewrite::{MAX_REWRITE_BYTES, RewriteDirection, Rewriter, Rewritten, Wants};
pub use upstream::{UpstreamKind, UpstreamProxy};
pub use ws::{MAX_RECORDED_PAYLOAD, WebSocketRegistry};

/// Decides which CONNECT tunnels are intercepted. Hosts it rejects get a
/// blind tunnel.
pub trait InterceptPolicy: Send + Sync + 'static {
    fn should_intercept(&self, host: &str, port: u16) -> bool;
}

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub listen: SocketAddr,
    /// Bytes of each request and each response kept for history. Traffic
    /// beyond this is still forwarded, just not stored.
    pub max_capture_bytes: usize,
    /// Largest accepted message head (request line or status line plus
    /// headers).
    pub max_head_bytes: usize,
    pub connect_timeout: Duration,
    /// How long a read may wait for data before the connection is dropped.
    pub idle_timeout: Duration,
    /// How long shutdown waits for open connections to finish.
    pub shutdown_grace: Duration,
    /// Another proxy that every upstream connection goes through.
    pub upstream: Option<UpstreamProxy>,
    /// Username and password clients must send in `Proxy-Authorization`.
    pub auth: Option<ProxyCredentials>,
}

/// Credentials for the proxy listener (Basic authentication).
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyCredentials {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for ProxyCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ProxyCredentials({}, password hidden)", self.username)
    }
}

impl std::str::FromStr for ProxyCredentials {
    type Err = String;

    /// Parses `user:password`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (username, password) = s
            .split_once(':')
            .ok_or_else(|| "proxy credentials look like user:password".to_string())?;
        if username.is_empty() || password.is_empty() {
            return Err("both a username and a password are needed".into());
        }
        Ok(Self {
            username: username.to_string(),
            password: password.to_string(),
        })
    }
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 8080)),
            max_capture_bytes: 10 * 1024 * 1024,
            max_head_bytes: 64 * 1024,
            connect_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
            shutdown_grace: Duration::from_secs(5),
            upstream: None,
            auth: None,
        }
    }
}

pub(crate) struct Intercept {
    pub interceptor: Arc<Interceptor>,
    pub policy: Arc<dyn InterceptPolicy>,
}

pub(crate) struct Context {
    pub config: ProxyConfig,
    pub sink: Arc<dyn CaptureSink>,
    pub intercept: Option<Intercept>,
    pub holds: Option<HoldController>,
    pub rewriter: Option<Arc<dyn Rewriter>>,
    pub websockets: WebSocketRegistry,
}

pub struct Proxy {
    listener: TcpListener,
    context: Context,
}

impl Proxy {
    pub async fn bind(config: ProxyConfig, sink: Arc<dyn CaptureSink>) -> std::io::Result<Self> {
        let listener = TcpListener::bind(config.listen).await?;
        Ok(Self {
            listener,
            context: Context {
                config,
                sink,
                intercept: None,
                holds: None,
                rewriter: None,
                websockets: WebSocketRegistry::default(),
            },
        })
    }

    /// Lets `holds` pause requests for a person to edit, forward or drop.
    /// Holding itself is switched on and off on the controller.
    pub fn with_holds(mut self, holds: HoldController) -> Self {
        self.context.holds = Some(holds);
        self
    }

    /// Applies match-and-replace rules to requests and responses.
    pub fn with_rewriter(mut self, rewriter: Arc<dyn Rewriter>) -> Self {
        self.context.rewriter = Some(rewriter);
        self
    }

    /// Turns on HTTPS interception for CONNECT tunnels that `policy`
    /// accepts.
    pub fn with_interception(
        mut self,
        interceptor: Arc<Interceptor>,
        policy: Arc<dyn InterceptPolicy>,
    ) -> Self {
        self.context.intercept = Some(Intercept {
            interceptor,
            policy,
        });
        self
    }

    /// Open WebSocket connections, for sending messages into them. Take a
    /// copy before calling [`Proxy::run`].
    pub fn websockets(&self) -> WebSocketRegistry {
        self.context.websockets.clone()
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Accepts connections until `shutdown` completes, then gives open
    /// connections `shutdown_grace` to finish.
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> std::io::Result<()> {
        let context = Arc::new(self.context);
        let mut tasks = JoinSet::new();
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => break,
                accepted = self.listener.accept() => match accepted {
                    Ok((stream, peer)) => {
                        let context = Arc::clone(&context);
                        tasks.spawn(async move {
                            connection::serve(stream, context).await;
                            debug!(%peer, "client connection closed");
                        });
                    }
                    Err(e) => {
                        // Usually a transient resource limit. Back off a
                        // little instead of spinning.
                        warn!("accept failed: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                },
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }

        let grace = context.config.shutdown_grace;
        info!(
            open = tasks.len(),
            "proxy stopping, waiting up to {grace:?} for open connections"
        );
        let drained =
            tokio::time::timeout(grace, async { while tasks.join_next().await.is_some() {} }).await;
        if drained.is_err() {
            info!(aborted = tasks.len(), "closing remaining connections");
        }
        Ok(())
    }
}
