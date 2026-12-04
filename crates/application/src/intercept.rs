use std::sync::Arc;

use krypton_proxy::InterceptPolicy;
use krypton_scope::Target;
use krypton_storage::Store;
use tracing::warn;

/// Which CONNECT tunnels to intercept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterceptMode {
    /// Only hosts where something could be in scope. Everything else gets
    /// a blind tunnel.
    InScope,
    /// Every host.
    All,
}

/// Decides interception from the scope policy current at CONNECT time.
pub struct ScopeInterception {
    store: Arc<Store>,
    mode: InterceptMode,
}

impl ScopeInterception {
    pub fn new(store: Arc<Store>, mode: InterceptMode) -> Self {
        Self { store, mode }
    }
}

impl InterceptPolicy for ScopeInterception {
    fn should_intercept(&self, host: &str, port: u16) -> bool {
        if self.mode == InterceptMode::All {
            return true;
        }
        let Ok(target) = Target::parse(&format!("https://{host}:{port}/")) else {
            return false;
        };
        match self.store.scope_policy() {
            Ok(policy) => policy.covers_origin(&target),
            Err(e) => {
                // Fail closed: without a policy, do not decrypt anything.
                warn!("could not load scope policy, not intercepting {host}:{port}: {e}");
                false
            }
        }
    }
}
