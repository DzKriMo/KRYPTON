use krypton_scope::{
    HostMatcher, PathPrefix, RuleError, Scheme, ScopePolicy, ScopeRule, TargetError, Verdict,
};

fn policy(rules: Vec<ScopeRule>) -> ScopePolicy {
    ScopePolicy::new(1, rules)
}

fn verdict(policy: &ScopePolicy, url: &str) -> Verdict {
    policy
        .evaluate_url(url)
        .unwrap_or_else(|e| panic!("{url} failed to parse: {e}"))
        .verdict
}

fn domain(d: &str) -> HostMatcher {
    HostMatcher::domain(d).expect("valid domain")
}

fn exact(h: &str) -> HostMatcher {
    HostMatcher::exact(h).expect("valid host")
}

fn net(n: &str) -> HostMatcher {
    HostMatcher::network(n).expect("valid network")
}

fn path(p: &str) -> PathPrefix {
    PathPrefix::parse(p).expect("valid path")
}

#[test]
fn empty_policy_includes_nothing() {
    let p = ScopePolicy::default();
    let d = p.evaluate_url("https://example.com/").expect("parse");
    assert_eq!(d.verdict, Verdict::NotIncluded);
    assert!(d.explanation.contains("no include rules"));
}

#[test]
fn exact_host_matches_only_that_host() {
    let p = policy(vec![ScopeRule::include(exact("app.example.com"))]);
    assert_eq!(verdict(&p, "https://app.example.com/"), Verdict::InScope);
    assert_eq!(verdict(&p, "https://APP.Example.COM/"), Verdict::InScope);
    assert_eq!(verdict(&p, "https://app.example.com./"), Verdict::InScope);
    assert_eq!(verdict(&p, "https://example.com/"), Verdict::NotIncluded);
    assert_eq!(
        verdict(&p, "https://x.app.example.com/"),
        Verdict::NotIncluded
    );
}

#[test]
fn domain_rule_respects_label_boundaries() {
    let p = policy(vec![ScopeRule::include(domain("example.com"))]);
    assert_eq!(verdict(&p, "https://example.com/"), Verdict::InScope);
    assert_eq!(verdict(&p, "https://a.b.example.com/"), Verdict::InScope);
    assert_eq!(verdict(&p, "https://badexample.com/"), Verdict::NotIncluded);
    assert_eq!(
        verdict(&p, "https://example.com.evil.net/"),
        Verdict::NotIncluded
    );
    assert_eq!(verdict(&p, "https://example.co/"), Verdict::NotIncluded);
}

#[test]
fn userinfo_does_not_change_the_host() {
    let p = policy(vec![ScopeRule::include(domain("example.com"))]);
    assert_eq!(
        verdict(&p, "https://example.com@evil.net/"),
        Verdict::NotIncluded
    );
    assert_eq!(
        verdict(&p, "https://evil.net@example.com/"),
        Verdict::InScope
    );
    // An encoded `@` in the host is not a valid host at all.
    assert!(p.evaluate_url("https://example.com%40evil.net/").is_err());
}

#[test]
fn idn_hosts_compare_in_punycode() {
    let p = policy(vec![ScopeRule::include(domain("bücher.example"))]);
    assert_eq!(
        verdict(&p, "https://xn--bcher-kva.example/"),
        Verdict::InScope
    );
    assert_eq!(
        verdict(&p, "https://shop.BÜCHER.example/"),
        Verdict::InScope
    );
}

#[test]
fn ports_and_schemes() {
    let p = policy(vec![
        ScopeRule::include(exact("example.com"))
            .with_scheme(Scheme::Https)
            .with_port(443)
            .expect("port"),
    ]);
    assert_eq!(verdict(&p, "https://example.com/"), Verdict::InScope);
    assert_eq!(verdict(&p, "https://example.com:443/"), Verdict::InScope);
    assert_eq!(verdict(&p, "wss://example.com/socket"), Verdict::InScope);
    assert_eq!(
        verdict(&p, "https://example.com:8443/"),
        Verdict::NotIncluded
    );
    assert_eq!(verdict(&p, "http://example.com/"), Verdict::NotIncluded);
    assert_eq!(verdict(&p, "http://example.com:443/"), Verdict::NotIncluded);
}

#[test]
fn port_zero_is_rejected() {
    let err = ScopeRule::include(exact("example.com")).with_port(0);
    assert_eq!(err, Err(RuleError::PortZero));
}

#[test]
fn ip_rules_match_literal_addresses_in_any_notation() {
    let p = policy(vec![ScopeRule::include(net("127.0.0.1"))]);
    assert_eq!(verdict(&p, "http://127.0.0.1/"), Verdict::InScope);
    assert_eq!(verdict(&p, "http://0x7f.0.0.1/"), Verdict::InScope);
    assert_eq!(verdict(&p, "http://2130706433/"), Verdict::InScope);
    assert_eq!(verdict(&p, "http://0177.0.0.1/"), Verdict::InScope);
    assert_eq!(verdict(&p, "http://[::ffff:127.0.0.1]/"), Verdict::InScope);
    assert_eq!(verdict(&p, "http://127.0.0.2/"), Verdict::NotIncluded);
    // Names are never resolved, so localhost is not 127.0.0.1 here.
    assert_eq!(verdict(&p, "http://localhost/"), Verdict::NotIncluded);
}

#[test]
fn cidr_and_ipv6_rules() {
    let p = policy(vec![
        ScopeRule::include(net("10.0.0.0/8")),
        ScopeRule::include(net("[2001:db8::1]")),
    ]);
    assert_eq!(verdict(&p, "http://10.20.30.40/"), Verdict::InScope);
    assert_eq!(verdict(&p, "http://11.0.0.1/"), Verdict::NotIncluded);
    assert_eq!(
        verdict(&p, "http://[2001:DB8:0::1]:8080/"),
        Verdict::InScope
    );
    assert_eq!(verdict(&p, "http://[2001:db8::2]/"), Verdict::NotIncluded);
}

#[test]
fn host_rules_never_match_ip_targets_and_vice_versa() {
    assert_eq!(
        HostMatcher::exact("192.168.0.1"),
        Err(RuleError::IpGivenAsHost("192.168.0.1".into()))
    );
    let p = policy(vec![ScopeRule::include(net("192.168.0.0/16"))]);
    assert_eq!(
        verdict(&p, "http://192.168.1.1.nip.io/"),
        Verdict::NotIncluded
    );
}

#[test]
fn wildcards_and_bad_hosts_are_rejected() {
    assert!(matches!(
        HostMatcher::domain("*.example.com"),
        Err(RuleError::Wildcard(_))
    ));
    assert!(matches!(
        HostMatcher::exact("exa mple.com"),
        Err(RuleError::InvalidHost(_))
    ));
    assert!(matches!(
        HostMatcher::exact("example..com"),
        Err(RuleError::InvalidHost(_))
    ));
    assert!(matches!(
        HostMatcher::exact(""),
        Err(RuleError::InvalidHost(_))
    ));
    assert!(matches!(
        HostMatcher::network("10.0.0.0/33"),
        Err(RuleError::InvalidNetwork(_))
    ));
}

#[test]
fn path_prefix_validation() {
    assert!(matches!(
        PathPrefix::parse("api"),
        Err(RuleError::PathNotAbsolute(_))
    ));
    assert!(matches!(
        PathPrefix::parse("/api/../admin"),
        Err(RuleError::PathDotSegment(_))
    ));
    assert!(matches!(
        PathPrefix::parse("/a%2fb"),
        Err(RuleError::PathForbiddenChar(_))
    ));
    assert!(matches!(
        PathPrefix::parse("/a?b"),
        Err(RuleError::PathForbiddenChar(_))
    ));
    assert_eq!(path("/api/").as_str(), "/api");
    assert_eq!(path("/").as_str(), "/");
}

#[test]
fn path_prefixes_match_whole_segments() {
    let p = policy(vec![
        ScopeRule::include(exact("example.com")).with_path(path("/api")),
    ]);
    assert_eq!(verdict(&p, "https://example.com/api"), Verdict::InScope);
    assert_eq!(verdict(&p, "https://example.com/api/"), Verdict::InScope);
    assert_eq!(
        verdict(&p, "https://example.com/api/v1?x=1"),
        Verdict::InScope
    );
    assert_eq!(
        verdict(&p, "https://example.com/apiv2"),
        Verdict::NotIncluded
    );
    assert_eq!(verdict(&p, "https://example.com/"), Verdict::NotIncluded);
    assert_eq!(verdict(&p, "https://example.com/API"), Verdict::NotIncluded);
}

#[test]
fn dot_segments_cannot_escape_an_included_path() {
    let p = policy(vec![
        ScopeRule::include(exact("example.com")).with_path(path("/api")),
    ]);
    assert_eq!(
        verdict(&p, "https://example.com/api/../admin"),
        Verdict::NotIncluded
    );
    assert_eq!(
        verdict(&p, "https://example.com/api/%2e%2e/admin"),
        Verdict::NotIncluded
    );
    assert_eq!(
        verdict(&p, "https://example.com/api%2f..%2fadmin"),
        Verdict::NotIncluded
    );
    assert_eq!(
        verdict(&p, "https://example.com/api\\..\\admin"),
        Verdict::NotIncluded
    );
    assert_eq!(
        verdict(&p, "https://example.com/api/..;/admin"),
        Verdict::NotIncluded
    );
}

#[test]
fn excludes_win_regardless_of_order() {
    let ex = ScopeRule::exclude(exact("example.com")).with_path(path("/admin"));
    let inc = ScopeRule::include(domain("example.com"));
    for rules in [vec![ex.clone(), inc.clone()], vec![inc, ex]] {
        let p = policy(rules);
        assert_eq!(verdict(&p, "https://example.com/"), Verdict::InScope);
        assert_eq!(
            verdict(&p, "https://example.com/admin/users"),
            Verdict::Excluded
        );
    }
}

#[test]
fn encoded_and_odd_paths_cannot_dodge_an_exclude() {
    let p = policy(vec![
        ScopeRule::include(exact("example.com")),
        ScopeRule::exclude(exact("example.com")).with_path(path("/admin")),
    ]);
    for url in [
        "https://example.com/admin",
        "https://example.com/ADMIN",
        "https://example.com/%61dmin",
        "https://example.com//admin",
        "https://example.com/x/../admin",
        "https://example.com/x/%2e%2e/admin",
        "https://example.com/x%2f..%2fadmin",
        "https://example.com/admin;jsessionid=1",
        "https://example.com/%2Fadmin",
        "https://example.com/.\\admin",
    ] {
        assert_eq!(verdict(&p, url), Verdict::Excluded, "{url}");
    }
    assert_eq!(
        verdict(&p, "https://example.com/administrator"),
        Verdict::InScope
    );
}

#[test]
fn redirects_are_judged_by_their_destination() {
    let p = policy(vec![ScopeRule::include(exact("app.example.com"))]);
    let stay = p
        .evaluate_redirect("https://app.example.com/login", "/home")
        .expect("parse");
    assert_eq!(stay.verdict, Verdict::InScope);
    assert_eq!(stay.target, "https://app.example.com:443/home");

    let leave = p
        .evaluate_redirect("https://app.example.com/login", "https://evil.net/")
        .expect("parse");
    assert_eq!(leave.verdict, Verdict::NotIncluded);

    let protocol_relative = p
        .evaluate_redirect("https://app.example.com/", "//evil.net/x")
        .expect("parse");
    assert_eq!(protocol_relative.verdict, Verdict::NotIncluded);

    let backslashes = p
        .evaluate_redirect("https://app.example.com/", "/\\evil.net/x")
        .expect("parse");
    assert_eq!(backslashes.verdict, Verdict::NotIncluded);
}

#[test]
fn malformed_and_unsupported_urls_are_errors() {
    let p = policy(vec![ScopeRule::include(domain("example.com"))]);
    assert!(matches!(
        p.evaluate_url("not a url"),
        Err(TargetError::Malformed { .. })
    ));
    assert!(matches!(
        p.evaluate_url("example.com/path"),
        Err(TargetError::Malformed { .. })
    ));
    assert!(matches!(
        p.evaluate_url("http://"),
        Err(TargetError::Malformed { .. })
    ));
    assert!(matches!(
        p.evaluate_url("http://exa mple.com/"),
        Err(TargetError::Malformed { .. })
    ));
    assert!(matches!(
        p.evaluate_url("ftp://example.com/"),
        Err(TargetError::UnsupportedScheme(_))
    ));
    assert!(matches!(
        p.evaluate_url("javascript:alert(1)"),
        Err(TargetError::UnsupportedScheme(_))
    ));
    assert!(matches!(
        p.evaluate_redirect("https://example.com/", "http://[::1"),
        Err(TargetError::Malformed { .. })
    ));
}

#[test]
fn decisions_carry_policy_version_and_rule() {
    let rule = ScopeRule::include(domain("example.com"));
    let id = rule.id;
    let p = ScopePolicy::new(7, vec![rule]);
    let d = p.evaluate_url("https://example.com/").expect("parse");
    assert_eq!(d.policy_version, 7);
    assert_eq!(d.matched_rule, Some(id));
    assert!(d.explanation.contains(&id.to_string()));
}

#[test]
fn rules_round_trip_through_json() {
    let rule = ScopeRule::exclude(net("10.0.0.0/8"))
        .with_scheme(Scheme::Http)
        .with_port(8080)
        .expect("port")
        .with_path(path("/internal"));
    let json = serde_json::to_string(&rule).expect("serialize");
    let back: ScopeRule = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(rule, back);

    let bad = json.replace("/internal", "/x/../y");
    assert!(serde_json::from_str::<ScopeRule>(&bad).is_err());
}

#[test]
fn origin_coverage_ignores_paths_but_not_whole_host_excludes() {
    let target = |url: &str| krypton_scope::Target::parse(url).expect("parse");
    let p = policy(vec![
        ScopeRule::include(exact("shop.test")).with_path(path("/api")),
        ScopeRule::exclude(exact("shop.test")).with_path(path("/api/admin")),
        ScopeRule::include(exact("old.test")),
        ScopeRule::exclude(exact("old.test")),
    ]);
    assert!(p.covers_origin(&target("https://shop.test/")));
    assert!(!p.covers_origin(&target("https://other.test/")));
    assert!(!p.covers_origin(&target("https://old.test/")));
}
