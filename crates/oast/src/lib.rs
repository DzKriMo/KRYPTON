//! A callback server for out-of-band checks (ADR 0020).
//!
//! A probe carries a unique id, written into a host name or a URL. When the
//! application under test resolves or fetches it, this server hears about
//! it and keeps a record. KRYPTON polls the records with a token and
//! matches ids to the probes that sent them.
//!
//! The server keeps records in memory only, up to [`KEEP`] of them.

mod dns;
mod http;

use std::collections::VecDeque;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

pub use dns::serve_dns;
pub use http::serve_http;

/// How many interactions the server keeps before dropping the oldest.
pub const KEEP: usize = 10_000;

/// Every id starts with this, followed by [`ID_DIGITS`] hex digits.
const ID_PREFIX: &str = "kr";
const ID_DIGITS: usize = 20;

/// A new random id, safe to use as a DNS label and in a URL path.
pub fn new_id() -> String {
    let hex = uuid::Uuid::new_v4().simple().to_string();
    format!("{ID_PREFIX}{}", &hex[..ID_DIGITS])
}

/// Every id in `text`, in order, without repeats. Case is ignored, since
/// DNS names may arrive in any case.
pub fn find_ids(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let len = ID_PREFIX.len() + ID_DIGITS;
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i + len <= bytes.len() {
        let candidate = &bytes[i..i + len];
        let digits = &candidate[ID_PREFIX.len()..];
        let bounded = bytes
            .get(i + len)
            .is_none_or(|b| !b.is_ascii_alphanumeric())
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric());
        if candidate.starts_with(ID_PREFIX.as_bytes())
            && digits.iter().all(|b| b.is_ascii_hexdigit())
            && bounded
        {
            let id = lower[i..i + len].to_string();
            if !out.contains(&id) {
                out.push(id);
            }
            i += len;
        } else {
            i += 1;
        }
    }
    out
}

/// How the application reached the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Http,
    Dns,
}

/// One time something reached the server with an id in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interaction {
    /// Increases by one for each interaction; poll with the last one seen.
    pub seq: u64,
    pub id: String,
    pub kind: Kind,
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// The address it came from. For DNS this is usually a resolver, not
    /// the application itself.
    pub remote: String,
    /// The request head for HTTP, or the name and type asked for DNS.
    pub detail: String,
}

/// The interactions heard so far.
#[derive(Debug, Default)]
pub struct Log {
    inner: Mutex<(u64, VecDeque<Interaction>)>,
}

impl Log {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one interaction per id found in `text`.
    pub fn record(&self, kind: Kind, remote: &str, text: &str, detail: &str) {
        let ids = find_ids(text);
        if ids.is_empty() {
            return;
        }
        let detail: String = detail.chars().take(2000).collect();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (seq, list) = &mut *guard;
        for id in ids {
            *seq += 1;
            if list.len() == KEEP {
                list.pop_front();
            }
            list.push_back(Interaction {
                seq: *seq,
                id,
                kind,
                at: OffsetDateTime::now_utc(),
                remote: remote.to_string(),
                detail: detail.clone(),
            });
        }
    }

    /// Interactions after `since`, oldest first, at most `limit`.
    pub fn since(&self, since: u64, limit: usize) -> Vec<Interaction> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .1
            .iter()
            .filter(|i| i.seq > since)
            .take(limit)
            .cloned()
            .collect()
    }
}

/// Compares two strings in time that depends only on their lengths.
fn same_secret(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_found_in_names_and_paths() {
        let id = new_id();
        assert_eq!(find_ids(&id), std::slice::from_ref(&id));
        let upper = format!("{}.OAST.EXAMPLE.COM", id.to_ascii_uppercase());
        assert_eq!(find_ids(&upper), std::slice::from_ref(&id));
        let head = format!("GET /{id} HTTP/1.1\r\nHost: {id}.oast.example.com\r\n\r\n");
        assert_eq!(find_ids(&head), std::slice::from_ref(&id));
        assert!(find_ids("kr123").is_empty());
        assert!(find_ids(&format!("x{id}")).is_empty());
    }

    #[test]
    fn the_log_keeps_order_and_drops_the_oldest() {
        let log = Log::new();
        let (a, b) = (new_id(), new_id());
        log.record(Kind::Http, "1.2.3.4:5", &a, "first");
        log.record(Kind::Dns, "1.2.3.4:5", &b, "second");
        log.record(Kind::Dns, "1.2.3.4:5", "nothing here", "ignored");
        let all = log.since(0, 100);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].id, a);
        assert_eq!(log.since(1, 100)[0].id, b);
        for _ in 0..KEEP {
            log.record(Kind::Http, "x", &a, "");
        }
        assert_eq!(log.since(0, usize::MAX).len(), KEEP);
    }

    #[test]
    fn secrets_compare() {
        assert!(same_secret("abc", "abc"));
        assert!(!same_secret("abc", "abd"));
        assert!(!same_secret("abc", "abcd"));
    }
}
