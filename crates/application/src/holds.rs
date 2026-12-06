//! Intercepting requests: which ones to hold, and recording what a person
//! decides. The proxy does the holding; this module supplies the policy
//! and makes sure every decision is audited.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use krypton_domain::{Actor, AuditEvent, AuditOutcome};
use krypton_http_model::fix_content_length;
use krypton_proxy::{
    DEFAULT_HOLD_TIMEOUT, HeldKind, HeldRequest, HoldController, HoldDecision, HoldPolicy,
};
use krypton_storage::Store;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::service::{AppError, Krypton};

/// Which requests to hold while interception is on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HoldRules {
    /// Only hold requests that are in scope. On by default.
    pub in_scope_only: bool,
    /// Only hold requests whose URL contains this text (case-insensitive).
    pub url_contains: Option<String>,
    /// Only hold these methods. Empty means every method.
    pub methods: Vec<String>,
    /// Also hold the responses to requests these rules pick.
    #[serde(default)]
    pub responses: bool,
    /// Also hold messages on WebSocket connections whose handshake URL
    /// these rules pick. The method filter does not apply to them.
    #[serde(default)]
    pub websockets: bool,
}

impl Default for HoldRules {
    fn default() -> Self {
        Self {
            in_scope_only: true,
            url_contains: None,
            methods: Vec::new(),
            responses: false,
            websockets: false,
        }
    }
}

struct RulePolicy {
    store: Arc<Store>,
    rules: Arc<RwLock<HoldRules>>,
}

impl HoldPolicy for RulePolicy {
    fn should_hold(&self, method: &str, url: &str) -> bool {
        let rules = self.rules.read().unwrap_or_else(|e| e.into_inner()).clone();
        if method != "WS"
            && !rules.methods.is_empty()
            && !rules.methods.iter().any(|m| m.eq_ignore_ascii_case(method))
        {
            return false;
        }
        if let Some(text) = rules.url_contains.as_deref().filter(|t| !t.is_empty()) {
            if !url.to_lowercase().contains(&text.to_lowercase()) {
                return false;
            }
        }
        if !rules.in_scope_only {
            return true;
        }
        match self.store.scope_policy() {
            Ok(policy) => policy.evaluate_url(url).is_ok_and(|d| d.is_in_scope()),
            Err(e) => {
                // Holding is the cautious choice when scope is unreadable:
                // nothing gets through without a person seeing it.
                warn!("could not load scope policy, holding {url}: {e}");
                true
            }
        }
    }
}

/// One interception session: the controller the proxy uses, the rules it
/// applies, and audited operations on held requests.
#[derive(Clone)]
pub struct InterceptSession {
    app: Krypton,
    controller: HoldController,
    rules: Arc<RwLock<HoldRules>>,
}

impl Krypton {
    /// Starts an interception session with default rules and holding off.
    pub fn intercept_session(&self) -> InterceptSession {
        self.intercept_session_with_timeout(DEFAULT_HOLD_TIMEOUT)
    }

    pub fn intercept_session_with_timeout(&self, timeout: Duration) -> InterceptSession {
        let rules = Arc::new(RwLock::new(HoldRules::default()));
        let policy = RulePolicy {
            store: self.store_arc(),
            rules: Arc::clone(&rules),
        };
        InterceptSession {
            app: self.clone(),
            controller: HoldController::new(Arc::new(policy), timeout),
            rules,
        }
    }
}

impl InterceptSession {
    /// The controller to hand to the proxy.
    pub fn controller(&self) -> HoldController {
        self.controller.clone()
    }

    pub fn is_enabled(&self) -> bool {
        self.controller.is_enabled()
    }

    /// Turns interception on or off. Off releases held requests unchanged.
    pub fn set_enabled(&self, actor: &Actor, enabled: bool) -> Result<(), AppError> {
        let released = if enabled {
            0
        } else {
            self.controller.pending().len()
        };
        self.controller.set_enabled(enabled);
        let mut event = AuditEvent::now(
            actor,
            if enabled {
                "intercept.on"
            } else {
                "intercept.off"
            },
            AuditOutcome::Allowed,
        );
        if released > 0 {
            event = event.with_detail(format!("{released} held request(s) forwarded unchanged"));
        }
        self.app.audit(event)
    }

    pub fn rules(&self) -> HoldRules {
        self.rules.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn set_rules(&self, actor: &Actor, rules: HoldRules) -> Result<(), AppError> {
        let detail = format!(
            "in scope only: {}; responses too: {}; WebSocket messages too: {}; URL contains: {}; methods: {}",
            rules.in_scope_only,
            rules.responses,
            rules.websockets,
            rules.url_contains.as_deref().unwrap_or("any"),
            if rules.methods.is_empty() {
                "any".to_string()
            } else {
                rules.methods.join(", ")
            }
        );
        self.controller.set_holds_responses(rules.responses);
        self.controller.set_holds_websockets(rules.websockets);
        *self.rules.write().unwrap_or_else(|e| e.into_inner()) = rules;
        self.app.audit(
            AuditEvent::now(actor, "intercept.rules", AuditOutcome::Allowed).with_detail(detail),
        )
    }

    pub fn pending(&self) -> Vec<HeldRequest> {
        self.controller.pending()
    }

    /// Forwards a held request or response. With `edited` set, those bytes
    /// are sent instead; with `fix_length`, their Content-Length is
    /// corrected first.
    pub fn forward(
        &self,
        actor: &Actor,
        id: u64,
        edited: Option<Vec<u8>>,
        fix_length: bool,
    ) -> Result<(), AppError> {
        let held = self.held(id)?;
        let bytes = match edited {
            Some(bytes) if fix_length => fixed_length(held.kind, bytes),
            Some(bytes) => bytes,
            None => held.bytes.clone(),
        };
        let changed = bytes != held.bytes;
        self.controller
            .decide(id, HoldDecision::Forward(bytes))
            .ok_or_else(|| gone(id))?;
        self.app.audit(
            AuditEvent::now(actor, "intercept.forward", AuditOutcome::Allowed)
                .with_target(held.url)
                .with_detail(format!(
                    "{}, {}",
                    kind_name(held.kind),
                    if changed { "edited" } else { "unchanged" }
                )),
        )
    }

    pub fn drop_request(&self, actor: &Actor, id: u64) -> Result<(), AppError> {
        let held = self
            .controller
            .decide(id, HoldDecision::Drop)
            .ok_or_else(|| gone(id))?;
        self.app.audit(
            AuditEvent::now(actor, "intercept.drop", AuditOutcome::Allowed)
                .with_target(held.url)
                .with_detail(kind_name(held.kind)),
        )
    }

    fn held(&self, id: u64) -> Result<HeldRequest, AppError> {
        self.controller.get(id).ok_or_else(|| gone(id))
    }
}

fn kind_name(kind: HeldKind) -> &'static str {
    match kind {
        HeldKind::Request => "request",
        HeldKind::Response => "response",
        HeldKind::WebSocketToServer => "WebSocket message to the server",
        HeldKind::WebSocketToClient => "WebSocket message to the client",
    }
}

/// Corrects `Content-Length` after an edit. Responses go through the
/// Inspector's lenient reader, which needs text; binary ones are sent as
/// they are.
fn fixed_length(kind: HeldKind, bytes: Vec<u8>) -> Vec<u8> {
    match kind {
        HeldKind::Request => fix_content_length(&bytes).unwrap_or(bytes),
        HeldKind::Response => match std::str::from_utf8(&bytes) {
            Ok(text) => krypton_codec::fix_length(text).into_bytes(),
            Err(_) => bytes,
        },
        // A message's length is in its frame, which is rebuilt.
        HeldKind::WebSocketToServer | HeldKind::WebSocketToClient => bytes,
    }
}

fn gone(id: u64) -> AppError {
    AppError::NotFound(format!(
        "held request {id} is no longer waiting; it may have timed out"
    ))
}
