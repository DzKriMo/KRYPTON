//! Holding requests so a person can edit, forward or drop them. See
//! `docs/decisions/0005-intercept-and-edit.md`.
//!
//! The proxy asks the [`HoldController`] whether to hold each request and,
//! if so, waits for a decision. Whoever drives the controller (the desktop
//! app, through the application layer) lists held requests and decides.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use time::OffsetDateTime;
use tokio::sync::oneshot;

/// Requests larger than this (head and body) are never held.
pub const MAX_HOLD_BYTES: usize = 8 * 1024 * 1024;
/// How long a held request waits for a decision before it is dropped.
pub const DEFAULT_HOLD_TIMEOUT: Duration = Duration::from_secs(300);

/// Decides which requests to hold while holding is on.
pub trait HoldPolicy: Send + Sync + 'static {
    fn should_hold(&self, method: &str, url: &str) -> bool;
}

/// A request waiting for a decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldRequest {
    pub id: u64,
    pub method: String,
    pub url: String,
    /// The exact bytes that will be sent upstream if forwarded unchanged.
    pub bytes: Vec<u8>,
    pub held_at: OffsetDateTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HoldDecision {
    /// Send these bytes upstream. Equal to the held bytes if unedited.
    Forward(Vec<u8>),
    Drop,
}

/// How a hold ended, as the proxy sees it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Released {
    Forward(Vec<u8>),
    Dropped,
    TimedOut,
}

struct Pending {
    request: HeldRequest,
    reply: oneshot::Sender<HoldDecision>,
}

struct Inner {
    enabled: AtomicBool,
    policy: Arc<dyn HoldPolicy>,
    timeout: Duration,
    next_id: AtomicU64,
    pending: Mutex<BTreeMap<u64, Pending>>,
}

/// Shared between the proxy and whoever makes decisions. Cheap to clone.
#[derive(Clone)]
pub struct HoldController {
    inner: Arc<Inner>,
}

impl HoldController {
    /// Starts with holding off.
    pub fn new(policy: Arc<dyn HoldPolicy>, timeout: Duration) -> Self {
        Self {
            inner: Arc::new(Inner {
                enabled: AtomicBool::new(false),
                policy,
                timeout,
                next_id: AtomicU64::new(1),
                pending: Mutex::new(BTreeMap::new()),
            }),
        }
    }

    fn pending_map(&self) -> std::sync::MutexGuard<'_, BTreeMap<u64, Pending>> {
        self.inner.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.enabled.load(Ordering::SeqCst)
    }

    /// Turns holding on or off. Turning it off forwards everything that is
    /// currently held, unchanged.
    pub fn set_enabled(&self, enabled: bool) {
        self.inner.enabled.store(enabled, Ordering::SeqCst);
        if !enabled {
            let released = std::mem::take(&mut *self.pending_map());
            for (_, pending) in released {
                let bytes = pending.request.bytes;
                let _ = pending.reply.send(HoldDecision::Forward(bytes));
            }
        }
    }

    /// Requests waiting for a decision, oldest first.
    pub fn pending(&self) -> Vec<HeldRequest> {
        self.pending_map()
            .values()
            .map(|p| p.request.clone())
            .collect()
    }

    /// Looks up one held request.
    pub fn get(&self, id: u64) -> Option<HeldRequest> {
        self.pending_map().get(&id).map(|p| p.request.clone())
    }

    /// Applies a decision. Returns the request it applied to, or `None` if
    /// nothing with that id is held (it may have timed out).
    pub fn decide(&self, id: u64, decision: HoldDecision) -> Option<HeldRequest> {
        let pending = self.pending_map().remove(&id)?;
        let request = pending.request.clone();
        let _ = pending.reply.send(decision);
        Some(request)
    }

    pub(crate) fn wants(&self, method: &str, url: &str) -> bool {
        self.is_enabled() && self.inner.policy.should_hold(method, url)
    }

    /// Holds a request until someone decides or the timeout passes.
    pub(crate) async fn hold(&self, method: &str, url: &str, bytes: Vec<u8>) -> Released {
        let id = self.inner.next_id.fetch_add(1, Ordering::SeqCst);
        let (reply, decision) = oneshot::channel();
        self.pending_map().insert(
            id,
            Pending {
                request: HeldRequest {
                    id,
                    method: method.to_string(),
                    url: url.to_string(),
                    bytes,
                    held_at: OffsetDateTime::now_utc(),
                },
                reply,
            },
        );
        match tokio::time::timeout(self.inner.timeout, decision).await {
            Ok(Ok(HoldDecision::Forward(bytes))) => Released::Forward(bytes),
            Ok(Ok(HoldDecision::Drop)) | Ok(Err(_)) => Released::Dropped,
            Err(_) => {
                self.pending_map().remove(&id);
                Released::TimedOut
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Everything;

    impl HoldPolicy for Everything {
        fn should_hold(&self, _method: &str, _url: &str) -> bool {
            true
        }
    }

    fn controller(timeout: Duration) -> HoldController {
        let c = HoldController::new(Arc::new(Everything), timeout);
        c.set_enabled(true);
        c
    }

    async fn wait_for_pending(c: &HoldController) -> HeldRequest {
        for _ in 0..200 {
            if let Some(first) = c.pending().into_iter().next() {
                return first;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("nothing was held");
    }

    #[tokio::test]
    async fn forward_with_edits() {
        let c = controller(Duration::from_secs(5));
        let task = tokio::spawn({
            let c = c.clone();
            async move { c.hold("GET", "http://a.test/", b"original".to_vec()).await }
        });
        let held = wait_for_pending(&c).await;
        assert_eq!(held.bytes, b"original");
        assert!(
            c.decide(held.id, HoldDecision::Forward(b"edited".to_vec()))
                .is_some()
        );
        assert_eq!(
            task.await.expect("task"),
            Released::Forward(b"edited".to_vec())
        );
        assert!(c.pending().is_empty());
        assert!(c.decide(held.id, HoldDecision::Drop).is_none());
    }

    #[tokio::test]
    async fn drop_and_timeout() {
        let c = controller(Duration::from_millis(50));
        let dropped = tokio::spawn({
            let c = c.clone();
            async move { c.hold("GET", "http://a.test/1", vec![]).await }
        });
        let held = wait_for_pending(&c).await;
        c.decide(held.id, HoldDecision::Drop);
        assert_eq!(dropped.await.expect("task"), Released::Dropped);

        let timed_out = c.hold("GET", "http://a.test/2", vec![]).await;
        assert_eq!(timed_out, Released::TimedOut);
        assert!(c.pending().is_empty());
    }

    #[tokio::test]
    async fn turning_off_releases_everything_unchanged() {
        let c = controller(Duration::from_secs(5));
        let task = tokio::spawn({
            let c = c.clone();
            async move { c.hold("POST", "http://a.test/", b"body".to_vec()).await }
        });
        wait_for_pending(&c).await;
        c.set_enabled(false);
        assert_eq!(
            task.await.expect("task"),
            Released::Forward(b"body".to_vec())
        );
        assert!(!c.wants("GET", "http://a.test/"));
    }
}
