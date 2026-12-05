use super::*;
use crate::args::BuildArgs;
use crate::build_flow::run_build_flow;
use axum::extract::State as AxumState;
use axum::response::sse::{Event, Sse};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;
use std::convert::Infallible;
use std::fs;
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

const SEQUENTIAL: [&str; 8] = [
    "prepare_ms",
    "scan_ms",
    "inline_delta_fallback_ms",
    "upload_ms",
    "create_ms",
    "stream_ms",
    "explain_ms",
    "download_ms",
];

#[test]
fn default_phases_serialize_to_an_empty_object() {
    assert_eq!(
        serde_json::to_value(ClientPhases::default()).unwrap(),
        json!({})
    );
}

#[test]
fn only_measured_phases_are_serialized() {
    let phases = ClientPhases {
        sync_path: Some(SyncPath::Full),
        prepare_ms: Some(1.5),
        scan_ms: Some(2.0),
        upload_ms: Some(3.25),
        create_ms: Some(4.0),
        cli_total_ms: Some(11.0),
        ..Default::default()
    };
    assert_eq!(
        serde_json::to_value(&phases).unwrap(),
        json!({
            "sync_path": "full",
            "prepare_ms": 1.5,
            "scan_ms": 2.0,
            "upload_ms": 3.25,
            "create_ms": 4.0,
            "cli_total_ms": 11.0,
        })
    );
    let inline = ClientPhases {
        sync_path: Some(SyncPath::InlineDelta),
        ..Default::default()
    };
    assert_eq!(
        serde_json::to_value(&inline).unwrap(),
        json!({ "sync_path": "inline_delta" })
    );
}

#[test]
fn attach_keeps_existing_fields_and_ignores_non_objects() {
    let phases = ClientPhases {
        cli_total_ms: Some(7.0),
        ..Default::default()
    };
    let mut doc = json!({ "build_id": "b1", "status": "succeeded", "total_seconds": 3.0 });
    phases.attach(&mut doc);
    assert_eq!(
        doc,
        json!({
            "build_id": "b1",
            "status": "succeeded",
            "total_seconds": 3.0,
            "client_phases": { "cli_total_ms": 7.0 },
        })
    );
    let mut not_obj = json!(["x"]);
    phases.attach(&mut not_obj);
    assert_eq!(not_obj, json!(["x"]));
}

#[test]
fn ms_between_rounds_and_never_goes_negative() {
    let t0 = Instant::now();
    let t1 = t0 + Duration::from_micros(1_234_567);
    assert_eq!(ms_between(t0, t1), 1234.57);
    assert_eq!(ms_between(t1, t0), 0.0);
}

#[test]
fn queue_wait_needs_a_queued_then_non_queued_observation() {
    let t0 = Instant::now();
    let at = |ms: u64| t0 + Duration::from_millis(ms);

    let mut left = QueueObserver::default();
    left.observe_at("", at(1));
    left.observe_at("queued", at(5));
    left.observe_at("queued", at(40));
    left.observe_at("running", at(120));
    left.observe_at("queued", at(200)); // later re-queues do not move the transition
    left.observe_at("succeeded", at(300));
    assert_eq!(left.queue_wait_ms(t0), Some(120.0));

    let mut canceled_in_queue = QueueObserver::default();
    canceled_in_queue.observe_at("queued", at(5));
    canceled_in_queue.observe_at("canceled", at(70));
    assert_eq!(canceled_in_queue.queue_wait_ms(t0), Some(70.0));

    // Already past `queued` at the first observation: the transition was never seen.
    let mut past = QueueObserver::default();
    past.observe_at("running", at(5));
    past.observe_at("queued", at(10));
    past.observe_at("running", at(20));
    assert_eq!(past.queue_wait_ms(t0), None);

    // Still queued, or nothing observed at all.
    let mut still = QueueObserver::default();
    still.observe_at("queued", at(5));
    assert_eq!(still.queue_wait_ms(t0), None);
    assert_eq!(QueueObserver::default().queue_wait_ms(t0), None);
}

struct MockBuild {
    /// `(event, payload)` frames sent on `GET /v1/builds/bld_cp/stream`.
    frames: Vec<(&'static str, Value)>,
    /// Body of `GET /v1/builds/bld_cp/artifact` (an unsigned `.app.zip`).
    artifact: Vec<u8>,
}

async fn start_mock(frames: Vec<(&'static str, Value)>) -> (String, tokio::task::JoinHandle<()>) {
    start_mock_with_artifact(frames, Vec::new()).await
}

async fn start_mock_with_artifact(
    frames: Vec<(&'static str, Value)>,
    artifact: Vec<u8>,
) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/v1/blobs/missing",
            post(|| async { Json(json!({ "missing": [] })) }),
        )
        .route(
            "/v1/builds/manifest",
            post(|| async { Json(json!({ "build_id": "bld_cp", "status": "queued" })) }),
        )
        .route(
            "/v1/builds/bld_cp/stream",
            get(|AxumState(st): AxumState<Arc<MockBuild>>| async move {
                let events: Vec<Result<Event, Infallible>> = st
                    .frames
                    .iter()
                    .map(|(ev, data)| Ok(Event::default().event(*ev).data(data.to_string())))
                    .collect();
                Sse::new(futures_util::stream::iter(events))
            }),
        )
        .route(
            "/v1/builds/bld_cp/explain",
            get(|| async { Json(json!({ "summary": "compile error" })) }),
        )
        .route(
            "/v1/builds/bld_cp/artifact",
            get(|AxumState(st): AxumState<Arc<MockBuild>>| async move { st.artifact.clone() }),
        )
        .with_state(Arc::new(MockBuild { frames, artifact }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

fn waiting_args(repo: &std::path::Path, url: &str) -> BuildArgs {
    BuildArgs {
        repo: repo.to_string_lossy().into_owned(),
        git_ref: "HEAD".into(),
        dirty: true,
        remote: true,
        json: true,
        url: url.into(),
        token: "tok_client_phases".into(),
        slot: "slot-cp".into(),
        ..Default::default()
    }
}

fn status(s: &str) -> (&'static str, Value) {
    ("status", json!({ "build_id": "bld_cp", "status": s }))
}

fn done(s: &str) -> (&'static str, Value) {
    (
        "done",
        json!({ "build_id": "bld_cp", "status": s, "total_seconds": 1.0 }),
    )
}

fn phases_of(doc: &Value) -> serde_json::Map<String, Value> {
    doc["client_phases"]
        .as_object()
        .unwrap_or_else(|| panic!("client_phases missing: {doc}"))
        .clone()
}

/// Sequential spans never add up to more than the total (0.01 ms rounding per span allowed).
fn assert_spans_within_total(cp: &serde_json::Map<String, Value>) {
    let total = cp["cli_total_ms"].as_f64().unwrap();
    let sum: f64 = SEQUENTIAL
        .iter()
        .filter_map(|k| cp.get(*k).and_then(Value::as_f64))
        .sum();
    assert!(
        sum <= total + 0.05,
        "spans {sum} > cli_total_ms {total}: {cp:?}"
    );
    if let (Some(q), Some(s)) = (
        cp.get("queue_wait_ms").and_then(Value::as_f64),
        cp.get("stream_ms").and_then(Value::as_f64),
    ) {
        assert!(q <= s, "queue_wait_ms {q} must lie inside stream_ms {s}");
    }
}

#[tokio::test]
async fn streamed_remote_build_reports_every_phase_it_ran() {
    let td = TempDir::new().unwrap();
    fs::write(td.path().join("Main.swift"), "let v = 1\n").unwrap();
    let (url, srv) = start_mock(vec![status("queued"), status("running"), done("succeeded")]).await;

    let doc = run_build_flow(&waiting_args(td.path(), &url), "build")
        .await
        .unwrap();
    assert_eq!(doc["build_id"], "bld_cp");
    assert_eq!(doc["status"], "succeeded");
    assert_eq!(doc["total_seconds"], 1.0);
    let cp = phases_of(&doc);
    assert_eq!(cp["sync_path"], "full");
    for k in [
        "prepare_ms",
        "scan_ms",
        "upload_ms",
        "create_ms",
        "queue_wait_ms",
        "stream_ms",
        "cli_total_ms",
    ] {
        assert!(cp[k].as_f64().is_some_and(|v| v >= 0.0), "{k}: {doc}");
    }
    for k in ["inline_delta_fallback_ms", "explain_ms", "download_ms"] {
        assert!(!cp.contains_key(k), "{k} did not run: {doc}");
    }
    assert_spans_within_total(&cp);
    srv.abort();
}

#[tokio::test]
async fn queue_wait_is_omitted_when_the_stream_never_shows_queued() {
    let td = TempDir::new().unwrap();
    fs::write(td.path().join("Main.swift"), "let v = 1\n").unwrap();
    let (url, srv) = start_mock(vec![status("running"), done("succeeded")]).await;

    let doc = run_build_flow(&waiting_args(td.path(), &url), "build")
        .await
        .unwrap();
    let cp = phases_of(&doc);
    assert!(cp["stream_ms"].as_f64().is_some(), "{doc}");
    assert!(
        !cp.contains_key("queue_wait_ms"),
        "the create response said queued, but the stream never observed the transition: {doc}"
    );
    assert_spans_within_total(&cp);
    srv.abort();
}

#[tokio::test]
async fn failed_build_times_explain_and_skips_download() {
    let td = TempDir::new().unwrap();
    fs::write(td.path().join("Main.swift"), "let v = 1\n").unwrap();
    let dest = TempDir::new().unwrap();
    let (url, srv) = start_mock(vec![status("queued"), done("failed")]).await;

    let args = BuildArgs {
        download_app: Some(dest.path().to_path_buf()),
        ..waiting_args(td.path(), &url)
    };
    let doc = run_build_flow(&args, "build").await.unwrap();
    assert_eq!(doc["status"], "failed");
    assert_eq!(doc["remote_explain"]["summary"], "compile error");
    let cp = phases_of(&doc);
    assert!(cp["explain_ms"].as_f64().is_some(), "{doc}");
    assert!(cp["queue_wait_ms"].as_f64().is_some(), "{doc}");
    assert!(
        !cp.contains_key("download_ms"),
        "a failed build downloads nothing: {doc}"
    );
    assert_spans_within_total(&cp);
    srv.abort();
}

#[tokio::test]
async fn download_app_is_timed_only_when_it_runs() {
    let td = TempDir::new().unwrap();
    fs::write(td.path().join("Main.swift"), "let v = 1\n").unwrap();
    let stage = TempDir::new().unwrap();
    let app = stage.path().join("src/Demo.app");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("Info.plist"), b"<plist/>").unwrap();
    fs::write(app.join("Demo"), b"\xcf\xfa\xed\xfe").unwrap();
    let zip = stage.path().join("Demo.app.zip");
    xcloom_pack::zip_parallel::pack_directory_to_ipa_zip(
        &stage.path().join("src"),
        &["Demo.app"],
        &zip,
    )
    .unwrap();
    let (url, srv) = start_mock_with_artifact(
        vec![status("queued"), status("running"), done("succeeded")],
        fs::read(&zip).unwrap(),
    )
    .await;

    let dest = TempDir::new().unwrap();
    let args = BuildArgs {
        download_app: Some(dest.path().join("out")),
        ..waiting_args(td.path(), &url)
    };
    let doc = run_build_flow(&args, "build").await.unwrap();
    assert_eq!(
        doc["downloaded_app_path"],
        json!(dest.path().join("out/Demo.app").display().to_string())
    );
    let cp = phases_of(&doc);
    assert!(cp["download_ms"].as_f64().is_some(), "{doc}");
    assert!(!cp.contains_key("explain_ms"), "{doc}");
    assert_spans_within_total(&cp);
    srv.abort();
}

struct EofThenPoll {
    stream_calls: std::sync::atomic::AtomicUsize,
    poll_calls: std::sync::atomic::AtomicUsize,
    /// Status `GET /v1/builds/bld_eof` returns after the first stream closes without `done`.
    poll_status: &'static str,
}

/// The first SSE stream shows `queued` and closes without `done`; the fallback poll returns
/// `poll_status`; a reconnected stream (only reached when that status is not terminal) sends
/// `running` and `done`.
async fn start_eof_mock(st: Arc<EofThenPoll>) -> (String, tokio::task::JoinHandle<()>) {
    use std::sync::atomic::Ordering;
    let app = Router::new()
        .route(
            "/v1/builds/bld_eof/stream",
            get(|AxumState(st): AxumState<Arc<EofThenPoll>>| async move {
                let first = st.stream_calls.fetch_add(1, Ordering::SeqCst) == 0;
                let frames = if first {
                    vec![("status", json!({ "status": "queued" }))]
                } else {
                    vec![
                        ("status", json!({ "status": "running" })),
                        (
                            "done",
                            json!({ "build_id": "bld_eof", "status": "succeeded" }),
                        ),
                    ]
                };
                let events: Vec<Result<Event, Infallible>> = frames
                    .into_iter()
                    .map(|(ev, data)| Ok(Event::default().event(ev).data(data.to_string())))
                    .collect();
                Sse::new(futures_util::stream::iter(events))
            }),
        )
        .route(
            "/v1/builds/bld_eof",
            get(|AxumState(st): AxumState<Arc<EofThenPoll>>| async move {
                st.poll_calls.fetch_add(1, Ordering::SeqCst);
                Json(json!({ "build_id": "bld_eof", "status": st.poll_status }))
            }),
        )
        .with_state(st);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn queue_wait_survives_sse_eof_then_poll_and_reconnect() {
    use std::sync::atomic::Ordering;
    // (poll status, expected stream connections): `running` leads to an SSE reconnect that
    // delivers `done`; `succeeded` ends the wait at the poll itself.
    for (poll_status, streams) in [("running", 2), ("succeeded", 1)] {
        let st = Arc::new(EofThenPoll {
            stream_calls: Default::default(),
            poll_calls: Default::default(),
            poll_status,
        });
        let (url, srv) = start_eof_mock(st.clone()).await;
        let mut queue = QueueObserver::default();
        let start = Instant::now();
        let done = crate::build_flow::stream_build_with_policy(
            &xcloom_core::http_client::loopback_client(),
            &url,
            "tok",
            "bld_eof",
            true,
            Duration::from_millis(5),
            Duration::from_millis(5),
            3,
            Some(4),
            &mut queue,
        )
        .await
        .unwrap();
        let elapsed = ms_since(start);
        assert_eq!(done["status"], "succeeded", "{poll_status}");
        assert_eq!(
            st.stream_calls.load(Ordering::SeqCst),
            streams,
            "{poll_status}"
        );
        assert_eq!(st.poll_calls.load(Ordering::SeqCst), 1, "{poll_status}");
        let wait = queue
            .queue_wait_ms(start)
            .unwrap_or_else(|| panic!("{poll_status}: queued -> EOF -> poll must time the queue"));
        assert!(wait <= elapsed, "{poll_status}: {wait} > {elapsed}");
        srv.abort();
    }
}

#[tokio::test]
async fn explain_ms_is_omitted_when_no_explain_request_is_sent() {
    let td = TempDir::new().unwrap();
    fs::write(td.path().join("Main.swift"), "let v = 1\n").unwrap();
    // A failed `done` payload without `build_id`: there is no ID to ask `/explain` about.
    let (url, srv) = start_mock(vec![
        status("queued"),
        ("done", json!({ "status": "failed" })),
    ])
    .await;
    let doc = run_build_flow(&waiting_args(td.path(), &url), "build")
        .await
        .unwrap();
    assert_eq!(doc["status"], "failed");
    assert!(doc.get("remote_explain").is_none(), "{doc}");
    let cp = phases_of(&doc);
    assert!(!cp.contains_key("explain_ms"), "{doc}");
    assert_spans_within_total(&cp);
    srv.abort();
}
