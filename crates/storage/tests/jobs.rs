use krypton_domain::{JobLimits, JobRecord, JobResult, JobStatus};
use krypton_storage::{ResultOrder, ResultQuery, Store};
use time::OffsetDateTime;
use uuid::Uuid;

fn project() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::create(dir.path(), "test").expect("create");
    (dir, store)
}

fn job(store: &Store) -> Uuid {
    let job = JobRecord {
        id: Uuid::new_v4(),
        kind: "intruder".into(),
        name: "login".into(),
        status: JobStatus::Running,
        total: 3,
        done: 0,
        errors: 0,
        limits: JobLimits::default(),
        actor: "cli".into(),
        created_at: OffsetDateTime::now_utc(),
        finished_at: None,
        error: None,
    };
    store.insert_job(&job, "{\"x\":1}").expect("insert");
    job.id
}

fn result(seq: u64, status: u16, length: u64, matched: bool) -> JobResult {
    JobResult {
        seq,
        exchange: None,
        payloads: vec![format!("p{seq}")],
        status: Some(status),
        length: Some(length),
        duration_ms: Some(10 * seq),
        error: None,
        matches: vec![matched],
        extracts: vec![matched.then(|| "token".to_string())],
    }
}

#[test]
fn a_job_round_trips_with_its_spec() {
    let (_dir, store) = project();
    let id = job(&store);
    let got = store.job(id).expect("job").expect("present");
    assert_eq!(got.kind, "intruder");
    assert_eq!(got.status, JobStatus::Running);
    assert_eq!(got.limits, JobLimits::default());
    assert_eq!(
        store.job_spec(id).expect("spec").as_deref(),
        Some("{\"x\":1}")
    );
    assert_eq!(store.jobs(10).expect("list").len(), 1);
    assert!(store.job(Uuid::new_v4()).expect("lookup").is_none());
}

#[test]
fn status_changes_stop_once_a_job_is_over() {
    let (_dir, store) = project();
    let id = job(&store);
    assert!(store.set_job_status(id, JobStatus::Paused).expect("pause"));
    assert_eq!(
        store.job_control(id).expect("control"),
        Some(JobStatus::Paused)
    );
    assert!(
        store
            .set_job_status(id, JobStatus::Cancelled)
            .expect("cancel")
    );
    assert!(
        !store
            .set_job_status(id, JobStatus::Running)
            .expect("resume")
    );

    // Finishing keeps the cancellation that came first.
    store
        .finish_job(id, JobStatus::Finished, None)
        .expect("finish");
    let got = store.job(id).expect("job").expect("present");
    assert_eq!(got.status, JobStatus::Cancelled);
    assert!(got.finished_at.is_some());
}

#[test]
fn progress_and_failure_are_recorded() {
    let (_dir, store) = project();
    let id = job(&store);
    store.job_progress(id, 3, 2, 1).expect("progress");
    store
        .finish_job(id, JobStatus::Failed, Some("scope refused"))
        .expect("finish");
    let got = store.job(id).expect("job").expect("present");
    assert_eq!((got.total, got.done, got.errors), (3, 2, 1));
    assert_eq!(got.status, JobStatus::Failed);
    assert_eq!(got.error.as_deref(), Some("scope refused"));
}

#[test]
fn results_sort_and_filter() {
    let (_dir, store) = project();
    let id = job(&store);
    store
        .insert_job_result(id, &result(0, 200, 50, false))
        .expect("r0");
    store
        .insert_job_result(id, &result(1, 302, 10, true))
        .expect("r1");
    store
        .insert_job_result(id, &result(2, 200, 90, false))
        .expect("r2");
    assert_eq!(store.job_result_count(id).expect("count"), 3);

    let all = store.job_results(id, &ResultQuery::default()).expect("all");
    assert_eq!(all.iter().map(|r| r.seq).collect::<Vec<_>>(), [0, 1, 2]);
    assert_eq!(all[1], result(1, 302, 10, true));

    let longest = store
        .job_results(
            id,
            &ResultQuery {
                order: ResultOrder::Length,
                descending: true,
                ..Default::default()
            },
        )
        .expect("by length");
    assert_eq!(longest.iter().map(|r| r.seq).collect::<Vec<_>>(), [2, 0, 1]);

    let ok = store
        .job_results(
            id,
            &ResultQuery {
                status: Some(200),
                ..Default::default()
            },
        )
        .expect("by status");
    assert_eq!(ok.len(), 2);

    let matched = store
        .job_results(
            id,
            &ResultQuery {
                matched_only: true,
                ..Default::default()
            },
        )
        .expect("matched");
    assert_eq!(matched.iter().map(|r| r.seq).collect::<Vec<_>>(), [1]);
}
