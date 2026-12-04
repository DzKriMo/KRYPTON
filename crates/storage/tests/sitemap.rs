use krypton_domain::{EndpointKey, ExchangeId, Observation, ParamLocation};
use krypton_storage::{MAX_PARAMS_PER_ENDPOINT, MAX_URLS_PER_ENDPOINT, Store};
use time::{Duration, OffsetDateTime};

fn project() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::create(dir.path(), "test").expect("create");
    (dir, store)
}

fn observation(method: &str, path: &str, url: &str, at: OffsetDateTime) -> Observation {
    Observation {
        key: EndpointKey {
            scheme: "https".into(),
            host: "Shop.test".into(),
            port: 443,
            method: method.into(),
            path: path.into(),
        },
        url: url.into(),
        exchange: ExchangeId::new(),
        at,
        status: Some(200),
        content_type: Some("application/json".into()),
        params: vec![(ParamLocation::Query, "q".into())],
    }
}

fn start() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time")
}

#[test]
fn observations_are_counted_per_endpoint() {
    let (_dir, store) = project();
    let first = observation(
        "GET",
        "/users/{n}",
        "https://shop.test/users/1?q=a",
        start(),
    );
    store.record_observation(&first).expect("record");
    let mut second = observation(
        "GET",
        "/users/{n}",
        "https://shop.test/users/2",
        start() + Duration::seconds(5),
    );
    second.status = Some(404);
    second.content_type = Some("text/html".into());
    second.params = vec![
        (ParamLocation::Query, "q".into()),
        (ParamLocation::Cookie, "session".into()),
    ];
    store.record_observation(&second).expect("record");
    // Older traffic arriving later (a rebuild, say) does not replace the
    // most recent URL.
    let old = observation(
        "GET",
        "/users/{n}",
        "https://shop.test/users/0",
        start() - Duration::seconds(5),
    );
    store.record_observation(&old).expect("record");
    store
        .record_observation(&observation(
            "POST",
            "/users/{n}",
            "https://shop.test/users/1",
            start(),
        ))
        .expect("record");

    let all = store.endpoints(None).expect("list");
    assert_eq!(all.len(), 2);
    let get = &all[0];
    assert_eq!(
        (get.key.method.as_str(), get.key.host.as_str()),
        ("GET", "shop.test")
    );
    assert_eq!(get.hits, 3);
    assert_eq!(get.first_seen, start() - Duration::seconds(5));
    assert_eq!(get.last_seen, start() + Duration::seconds(5));
    assert_eq!(get.last_url, "https://shop.test/users/2");
    assert_eq!(get.last_exchange, second.exchange);
    assert_eq!(get.statuses, [(200, 2), (404, 1)]);
    assert_eq!(get.content_types[0], ("application/json".to_string(), 2));
    assert_eq!(get.param_count, 2);

    let detail = store.endpoint(get.id).expect("read").expect("exists");
    let params: Vec<_> = detail
        .params
        .iter()
        .map(|p| (p.location, p.name.as_str(), p.count))
        .collect();
    assert_eq!(
        params,
        [
            (ParamLocation::Cookie, "session", 1),
            (ParamLocation::Query, "q", 3)
        ]
    );
    assert_eq!(
        detail.sample_urls,
        [
            "https://shop.test/users/1?q=a",
            "https://shop.test/users/2",
            "https://shop.test/users/0"
        ]
    );

    assert_eq!(store.endpoints(Some("SHOP.test")).expect("list").len(), 2);
    assert!(
        store
            .endpoints(Some("other.test"))
            .expect("list")
            .is_empty()
    );
    assert!(store.endpoint(9999).expect("read").is_none());

    store.clear_endpoints().expect("clear");
    assert!(store.endpoints(None).expect("list").is_empty());
}

#[test]
fn parameters_and_urls_are_capped() {
    let (_dir, store) = project();
    for i in 0..(MAX_URLS_PER_ENDPOINT + 5) {
        let mut o = observation(
            "GET",
            "/search",
            &format!("https://shop.test/search?q={i}"),
            start(),
        );
        o.params = (0..30)
            .map(|p| (ParamLocation::Json, format!("f{i}_{p}")))
            .collect();
        store.record_observation(&o).expect("record");
    }
    let id = store.endpoints(None).expect("list")[0].id;
    let detail = store.endpoint(id).expect("read").expect("exists");
    assert_eq!(detail.sample_urls.len() as u64, MAX_URLS_PER_ENDPOINT);
    assert_eq!(detail.params.len() as u64, MAX_PARAMS_PER_ENDPOINT);
}
