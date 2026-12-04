#![no_main]

use krypton_scope::{HostMatcher, PathPrefix, ScopePolicy, ScopeRule, Verdict};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    let include = ScopeRule::include(HostMatcher::domain("example.com").expect("domain"));
    let exclude = ScopeRule::exclude(HostMatcher::exact("example.com").expect("host"))
        .with_path(PathPrefix::parse("/admin").expect("path"));
    let wide = ScopePolicy::new(1, vec![include.clone()]);
    let narrow = ScopePolicy::new(2, vec![include, exclude]);

    let _ = wide.evaluate_redirect("https://example.com/start", input);
    if let (Ok(a), Ok(b)) = (wide.evaluate_url(input), narrow.evaluate_url(input)) {
        // Adding an exclude rule can only narrow scope.
        if b.verdict == Verdict::InScope {
            assert_eq!(a.verdict, Verdict::InScope);
        }
    }
});
