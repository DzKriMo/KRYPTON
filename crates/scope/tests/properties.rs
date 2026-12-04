//! Property tests for scope evaluation. The important ones are the
//! safety properties: adding an exclude rule never widens scope, lookalike
//! hosts are never included, and a redirect is judged exactly like a
//! direct request to its destination.

use krypton_scope::{HostMatcher, PathPrefix, ScopePolicy, ScopeRule, Verdict};
use proptest::prelude::*;

fn include_example() -> ScopeRule {
    ScopeRule::include(HostMatcher::domain("example.com").expect("domain"))
}

/// Path characters, weighted toward the ones used in bypass attempts.
fn tricky_path() -> impl Strategy<Value = String> {
    proptest::collection::vec(
        prop_oneof![
            4 => "[a-zA-Z0-9]{1,6}",
            1 => Just("/".to_string()),
            1 => Just("//".to_string()),
            1 => Just("..".to_string()),
            1 => Just(".".to_string()),
            1 => Just("%2e".to_string()),
            1 => Just("%2E%2e".to_string()),
            1 => Just("%2f".to_string()),
            1 => Just("%5c".to_string()),
            1 => Just("\\".to_string()),
            1 => Just(";x=1".to_string()),
            1 => Just("%61".to_string()),
            1 => Just("ADMIN".to_string()),
            1 => Just("admin".to_string()),
        ],
        0..12,
    )
    .prop_map(|parts| format!("/{}", parts.join("")))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]

    #[test]
    fn evaluation_never_panics(input in r"\PC{0,120}") {
        let policy = ScopePolicy::new(1, vec![include_example()]);
        let _ = policy.evaluate_url(&input);
        let _ = policy.evaluate_redirect("https://example.com/a", &input);
    }

    #[test]
    fn url_shaped_input_never_panics(
        scheme in "(http|https|ws|wss|ftp|HTTP)",
        host in r"[a-z0-9.%@:\[\]_-]{0,30}",
        path in "[ -~]{0,60}",
    ) {
        let policy = ScopePolicy::new(1, vec![include_example()]);
        let _ = policy.evaluate_url(&format!("{scheme}://{host}/{path}"));
    }

    #[test]
    fn adding_an_exclude_never_widens_scope(path in tricky_path(), excluded in "/[a-z]{1,6}") {
        let base = ScopePolicy::new(1, vec![include_example()]);
        let narrowed = ScopePolicy::new(2, vec![
            include_example(),
            ScopeRule::exclude(HostMatcher::exact("example.com").expect("host"))
                .with_path(PathPrefix::parse(&excluded).expect("path")),
        ]);
        let url = format!("https://example.com{path}");
        if let (Ok(before), Ok(after)) = (base.evaluate_url(&url), narrowed.evaluate_url(&url)) {
            if after.verdict == Verdict::InScope {
                prop_assert_eq!(before.verdict, Verdict::InScope);
            }
        }
    }

    #[test]
    fn paths_that_reach_an_excluded_prefix_stay_excluded(prefix in tricky_path(), path in tricky_path()) {
        let policy = ScopePolicy::new(1, vec![
            include_example(),
            ScopeRule::exclude(HostMatcher::exact("example.com").expect("host"))
                .with_path(PathPrefix::parse("/admin").expect("path")),
        ]);
        let url = format!("https://example.com{prefix}/admin{path}");
        let Ok(target) = krypton_scope::Target::parse(&url) else {
            return Ok(());
        };
        // Dot segments may legitimately lead out of /admin. Whatever the
        // path resolves to, if a lenient server would land under /admin,
        // the target must not be in scope.
        let lenient = target.lenient_path().to_ascii_lowercase();
        if lenient == "/admin" || lenient.starts_with("/admin/") {
            let decision = policy.evaluate(&target);
            prop_assert_ne!(decision.verdict, Verdict::InScope, "{} resolves to {}", url, lenient);
        }
    }

    #[test]
    fn included_paths_cannot_escape_their_prefix(path in tricky_path()) {
        let policy = ScopePolicy::new(1, vec![
            ScopeRule::include(HostMatcher::exact("example.com").expect("host"))
                .with_path(PathPrefix::parse("/api").expect("path")),
        ]);
        let url = format!("https://example.com/api{path}");
        if let Ok(decision) = policy.evaluate_url(&url) {
            if decision.verdict == Verdict::InScope {
                let normalized = krypton_scope::Target::parse(&url).expect("parsed above").lenient_path();
                prop_assert!(
                    normalized == "/api" || normalized.starts_with("/api/"),
                    "{} normalized to {}", url, normalized
                );
            }
        }
    }

    #[test]
    fn lookalike_hosts_are_never_included(label in "[a-z0-9]{1,10}") {
        let policy = ScopePolicy::new(1, vec![include_example()]);
        for host in [
            format!("{label}example.com"),
            format!("example.com.{label}"),
            format!("example.com{label}"),
            format!("{label}-example.com"),
        ] {
            // Some of these are not valid hosts at all (a numeric last
            // label makes the parser expect IPv4). Rejection is fine too.
            if let Ok(decision) = policy.evaluate_url(&format!("https://{host}/")) {
                prop_assert_eq!(decision.verdict, Verdict::NotIncluded, "{}", host);
            }
        }
        let sub = policy.evaluate_url(&format!("https://{label}.example.com/")).expect("valid url");
        prop_assert_eq!(sub.verdict, Verdict::InScope);
    }

    #[test]
    fn absolute_redirects_are_judged_like_direct_requests(
        from_host in r"(example\.com|evil\.test|a\.example\.com)",
        to_host in r"(example\.com|evil\.test|a\.example\.com|example\.com\.evil\.test)",
        path in tricky_path(),
    ) {
        let policy = ScopePolicy::new(1, vec![include_example()]);
        let destination = format!("https://{to_host}{path}");
        let direct = policy.evaluate_url(&destination);
        let redirected = policy.evaluate_redirect(&format!("https://{from_host}/start"), &destination);
        match (direct, redirected) {
            (Ok(a), Ok(b)) => prop_assert_eq!(a.verdict, b.verdict),
            (Err(_), Err(_)) => {}
            (a, b) => prop_assert!(false, "direct {:?} but redirect {:?}", a, b),
        }
    }
}
