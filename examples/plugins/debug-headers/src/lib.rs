//! An example KRYPTON plugin (interface version 1).
//!
//! The host calls `alloc` to get room for its input, writes one exchange
//! there as JSON, and calls `check` with where it is. `check` returns
//! where its answer is, as `(pointer << 32) | length`: a JSON list of what
//! it saw. The module imports nothing; it only sees what it is given.

use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct Input {
    response_head: Option<String>,
}

#[derive(Serialize)]
struct Output {
    id: &'static str,
    title: String,
    severity: &'static str,
    confidence: &'static str,
    scope: &'static str,
    detail: String,
    description: &'static str,
    remediation: &'static str,
    evidence: String,
}

/// Headers that only appear when debug tooling is on, and what they mean.
const SIGNS: &[(&str, &str)] = &[
    ("x-debug-token", "Symfony's web profiler"),
    ("x-debug-token-link", "Symfony's web profiler"),
    ("x-clockwork-id", "Clockwork"),
    ("x-debugbar-id", "Laravel Debugbar"),
    ("sourcemap", "a source map"),
    ("x-sourcemap", "a source map"),
];

fn find(head: &str) -> Vec<Output> {
    let mut out = Vec::new();
    for line in head.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        if let Some((_, what)) = SIGNS.iter().find(|(sign, _)| *sign == name) {
            out.push(Output {
                id: "debug-tooling",
                title: format!("Debug tooling exposed: {what}"),
                severity: "medium",
                confidence: "firm",
                scope: "host",
                detail: name.clone(),
                description: "A response header shows that debug tooling is switched on. Such \
                    tools often show source code, configuration, queries and other users' \
                    requests.",
                remediation: "Turn debug tooling off in production, or limit it to the \
                    developers' addresses.",
                evidence: format!("{name}: {}", value.trim()),
            });
        }
    }
    out
}

/// Gives the host room for its input.
#[unsafe(no_mangle)]
pub extern "C" fn alloc(len: i32) -> i32 {
    let mut buffer = Vec::<u8>::with_capacity(len.max(0) as usize);
    let ptr = buffer.as_mut_ptr();
    std::mem::forget(buffer);
    ptr as i32
}

#[unsafe(no_mangle)]
pub extern "C" fn check(ptr: i32, len: i32) -> i64 {
    // SAFETY: the host wrote `len` bytes at `ptr`, in room it got from
    // `alloc`.
    let input = unsafe { std::slice::from_raw_parts(ptr as *const u8, len.max(0) as usize) };
    let found = serde_json::from_slice::<Input>(input)
        .ok()
        .and_then(|i| i.response_head)
        .map(|head| find(&head))
        .unwrap_or_default();
    let answer = serde_json::to_vec(&found).unwrap_or_else(|_| b"[]".to_vec());
    let (ptr, len) = (answer.as_ptr() as i64, answer.len() as i64);
    std::mem::forget(answer);
    (ptr << 32) | len
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_headers_are_found() {
        let found = find("HTTP/1.1 200 OK\r\nX-Debug-Token: 1a2b3c\r\nServer: x\r\n");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].detail, "x-debug-token");
        assert!(find("HTTP/1.1 200 OK\r\nServer: x\r\n").is_empty());
    }
}
