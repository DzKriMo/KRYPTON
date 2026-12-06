use krypton_domain::{ExchangeId, ExchangeRecord, RepeaterTab, Source};
use krypton_storage::Store;
use time::OffsetDateTime;
use uuid::Uuid;

fn project() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::create(dir.path(), "test").expect("create");
    (dir, store)
}

fn tab(store: &Store, name: &str, collection: Option<Uuid>, open: bool) -> RepeaterTab {
    let tab = RepeaterTab {
        id: Uuid::new_v4(),
        collection,
        name: name.into(),
        target: "https://shop.test".into(),
        request: "GET / HTTP/1.1\nHost: shop.test\n\n".into(),
        raw: false,
        use_variables: true,
        parent: None,
        open,
        position: store.next_repeater_position().expect("position"),
        updated_at: OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("time"),
        role: None,
    };
    store.save_repeater_tab(&tab).expect("save");
    tab
}

fn exchange(store: &Store, at: i64) -> ExchangeId {
    let request_blob = store.put_blob(b"GET / HTTP/1.1\r\n\r\n").expect("blob");
    let record = ExchangeRecord {
        id: ExchangeId::new(),
        source: Source::Repeater,
        method: "GET".into(),
        url: "https://shop.test/".into(),
        host: "shop.test".into(),
        port: 443,
        protocol: "HTTP/1.1".into(),
        request_blob,
        request_size: 18,
        request_truncated: false,
        original_request_blob: None,
        original_request_size: None,
        response_blob: None,
        response_size: None,
        response_truncated: false,
        original_response_blob: None,
        original_response_size: None,
        rewrites: Vec::new(),
        job: None,
        status_code: Some(200),
        started_at: OffsetDateTime::from_unix_timestamp(at).expect("time"),
        duration_ms: Some(1),
        in_scope: true,
        error: None,
        parent: None,
    };
    store.insert_exchange(&record).expect("insert");
    record.id
}

#[test]
fn tabs_are_saved_updated_and_keep_their_sends() {
    let (_dir, store) = project();
    let mut first = tab(&store, "login", None, true);
    let second = tab(&store, "cart", None, true);
    assert_eq!((first.position, second.position), (0, 1));

    let older = exchange(&store, 100);
    let newer = exchange(&store, 200);
    store.add_repeater_send(first.id, older).expect("link");
    store.add_repeater_send(first.id, newer).expect("link");
    store
        .add_repeater_send(first.id, newer)
        .expect("linking twice is harmless");

    first.request = "POST /login HTTP/1.1\n\n".into();
    first.name = "login v2".into();
    store.save_repeater_tab(&first).expect("update");
    assert_eq!(
        store.repeater_tab(first.id).expect("read"),
        Some(first.clone())
    );
    // Updating a tab keeps its history.
    assert_eq!(
        store.repeater_sends(first.id, 10).expect("sends"),
        [newer, older]
    );
    assert_eq!(store.repeater_sends(first.id, 1).expect("sends"), [newer]);

    let names: Vec<_> = store
        .repeater_tabs()
        .expect("tabs")
        .into_iter()
        .map(|t| t.name)
        .collect();
    assert_eq!(names, ["login v2", "cart"]);

    assert!(store.delete_repeater_tab(first.id).expect("delete"));
    assert!(!store.delete_repeater_tab(first.id).expect("delete again"));
    assert!(
        store
            .repeater_sends(first.id, 10)
            .expect("sends")
            .is_empty()
    );
    assert!(
        store.exchange(newer).expect("read").is_some(),
        "exchanges stay"
    );
}

#[test]
fn deleting_a_collection_keeps_its_open_tabs() {
    let (_dir, store) = project();
    let id = Uuid::new_v4();
    store
        .insert_repeater_collection(id, "Auth")
        .expect("insert");
    store
        .insert_repeater_collection(Uuid::new_v4(), "Cart")
        .expect("insert");
    assert!(
        store
            .rename_repeater_collection(id, "Auth flows")
            .expect("rename")
    );
    let collections = store.repeater_collections().expect("list");
    assert_eq!(
        collections
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>(),
        ["Auth flows", "Cart"]
    );

    let open = tab(&store, "open", Some(id), true);
    let closed = tab(&store, "closed", Some(id), false);
    assert!(store.delete_repeater_collection(id).expect("delete"));
    assert!(store.repeater_tab(closed.id).expect("read").is_none());
    let kept = store.repeater_tab(open.id).expect("read").expect("kept");
    assert_eq!(kept.collection, None);
    assert!(!store.delete_repeater_collection(id).expect("gone"));
}

#[test]
fn variables_are_set_replaced_and_removed() {
    let (_dir, store) = project();
    store.set_variable("token", "abc").expect("set");
    store.set_variable("host", "shop.test").expect("set");
    store.set_variable("token", "def").expect("replace");
    let vars: Vec<_> = store
        .variables()
        .expect("list")
        .into_iter()
        .map(|v| (v.name, v.value))
        .collect();
    assert_eq!(
        vars,
        [
            ("host".to_string(), "shop.test".to_string()),
            ("token".to_string(), "def".to_string())
        ]
    );
    assert!(store.remove_variable("token").expect("remove"));
    assert!(!store.remove_variable("token").expect("remove again"));
}
