//! `run --remote` / `preview --remote` against a loopback control plane that accepts the
//! source upload, streams the build over SSE, and serves the unsigned `.app` artifact.

use super::*;
use crate::output::error_code;
use crate::{Cli, Commands};
use axum::extract::{Path as AxPath, State as AxState};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use std::fs;
use std::sync::{Arc, Mutex};

const TOKEN: &str = "tok_remote_loop";

struct Remote {
    outcome: &'static str,
    manifests: Mutex<Vec<Value>>,
    app_zip: Vec<u8>,
}

fn sse(frames: &[(&str, Value)]) -> String {
    frames
        .iter()
        .enumerate()
        .map(|(i, (event, data))| format!("event: {event}\nid: {i}\ndata: {data}\n\n"))
        .collect()
}

async fn spawn_remote(outcome: &'static str, app_zip: Vec<u8>) -> (Arc<Remote>, String) {
    let st = Arc::new(Remote {
        outcome,
        manifests: Mutex::new(Vec::new()),
        app_zip,
    });
    let app = Router::new()
        .route(
            "/v1/blobs/missing",
            post(|Json(body): Json<Value>| async move { Json(json!({ "missing": body["hashes"] })) }),
        )
        .route("/v1/blobs/batch", post(|| async { StatusCode::OK }))
        .route(
            "/v1/builds/manifest",
            post(|AxState(st): AxState<Arc<Remote>>, Json(body): Json<Value>| async move {
                st.manifests.lock().unwrap().push(body);
                Json(json!({ "build_id": "vx_20261129_rl01", "status": "queued" }))
            }),
        )
        .route(
            "/v1/builds/{id}/stream",
            get(|AxState(st): AxState<Arc<Remote>>, AxPath(id): AxPath<String>| async move {
                let phases = json!([
                    { "key": "queue", "label": "Queue", "seconds": 0.4, "status": "done" },
                    { "key": "compile", "label": "Compile & link", "seconds": 3.1, "status": "running" }
                ]);
                let body = sse(&[
                    ("status", json!({ "build_id": id, "status": "running", "current_phase": "compile", "phases": phases })),
                    ("log", json!({ "line": "CompileSwift ContentView.swift" })),
                    ("done", json!({
                        "build_id": id, "status": st.outcome,
                        "error": if st.outcome == "failed" { json!("xcodebuild exited with 65") } else { Value::Null },
                    })),
                ]);
                ([("content-type", "text/event-stream")], body)
            }),
        )
        .route(
            "/v1/builds/{id}/artifact",
            get(|AxState(st): AxState<Arc<Remote>>| async move {
                ([("x-xcloom-artifact-kind", "app_bundle")], st.app_zip.clone()).into_response()
            }),
        )
        .route(
            "/v1/builds/{id}/explain",
            get(|| async {
                Json(json!({ "ok": true, "matched": true, "diagnoses": [{
                    "title": "Swift compile error", "root_cause": "cannot find 'Foo' in scope",
                    "suggested_commands": ["xcloom builds logs vx_20261129_rl01 --errors"]
                }]}))
            }),
        )
        .with_state(st.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (st, format!("http://{addr}"))
}

fn demo_repo(root: &Path) -> PathBuf {
    let repo = root.join("DemoApp");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::write(repo.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(repo.join("Sources/App.swift"), "print(\"hi\")\n").unwrap();
    repo
}

fn app_zip(root: &Path) -> Vec<u8> {
    let stage = root.join("zip-stage");
    let app = stage.join("DemoApp.app");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("Info.plist"), b"<plist/>").unwrap();
    fs::write(app.join("DemoApp"), b"\xcf\xfa\xed\xfe").unwrap();
    let zip = root.join("DemoApp.app.zip");
    xcloom_pack::zip_parallel::pack_directory_to_ipa_zip(&stage, &["DemoApp.app"], &zip).unwrap();
    fs::read(zip).unwrap()
}

fn request<'a>(repo: &'a Path, url: &'a str) -> RemoteAppRequest<'a> {
    RemoteAppRequest {
        repo,
        scheme: "DemoApp",
        configuration: "",
        platform: "ios-simulator",
        json: true,
        url,
        token: TOKEN,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_build_downloads_the_app_for_the_local_install_step() {
    let td = tempfile::tempdir().unwrap();
    let repo = demo_repo(td.path());
    let (st, url) = spawn_remote("succeeded", app_zip(td.path())).await;
    let cache = td.path().join("cache");
    // A stale download from an earlier run is replaced, never mixed in.
    let dest = download_dir(&cache, &repo, "ios-simulator");
    fs::create_dir_all(dest.join("Old.app")).unwrap();

    let res = build_app_remotely_in(&cache, request(&repo, &url))
        .await
        .unwrap();
    assert_eq!(res["status"], "succeeded");
    assert_eq!(res["remote"], true);
    let app = PathBuf::from(res["app_path"].as_str().unwrap());
    assert_eq!(app, dest.join("DemoApp.app"));
    assert!(app.join("Info.plist").is_file());
    assert!(!dest.join("Old.app").exists());
    assert_eq!(res["console_url"], format!("{url}/builds/vx_20261129_rl01"));

    let manifests = st.manifests.lock().unwrap();
    assert_eq!(manifests.len(), 1);
    assert_eq!(manifests[0]["extra"]["platform"], "ios-simulator");
    assert_eq!(manifests[0]["extra"]["return_unsigned_app"], true);
    assert_eq!(manifests[0]["scheme"], "DemoApp");
    assert!(manifests[0]["manifest"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["path"] == "Sources/App.swift"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_remote_build_returns_build_failed_with_the_server_explanation() {
    let td = tempfile::tempdir().unwrap();
    let repo = demo_repo(td.path());
    let (_st, url) = spawn_remote("failed", app_zip(td.path())).await;
    let cache = td.path().join("cache");
    let err = build_app_remotely_in(&cache, request(&repo, &url))
        .await
        .unwrap_err();
    assert_eq!(error_code(&err), "build_failed");
    assert!(
        err.to_string().contains(
            "remote build vx_20261129_rl01 ended with status 'failed': xcodebuild exited with 65"
        ),
        "{err:#}"
    );
}

#[test]
fn finish_remote_app_requires_a_downloaded_bundle() {
    let mut ok_without_app = json!({ "build_id": "vx_1", "status": "succeeded" });
    let err = finish_remote_app(&mut ok_without_app, true).unwrap_err();
    assert_eq!(error_code(&err), "unavailable");
}

#[test]
fn preview_remote_publishes_unless_a_live_or_staged_mode_was_asked_for() {
    let parse = |argv: &[&str]| match Cli::try_parse_from(argv).unwrap().cmd {
        Commands::Preview(p) => *p,
        _ => panic!("preview"),
    };
    let built = json!({ "build_id": "vx_9", "app_path": "/tmp/r/DemoApp.app" });

    let mut plain = parse(&["xcloom", "preview", "--remote"]);
    assert!(plain.remote);
    apply_remote_preview_target(&mut plain, &built);
    assert_eq!(
        plain.target.as_deref(),
        Some(Path::new("/tmp/r/DemoApp.app"))
    );
    assert!(plain.persist);
    assert_eq!(plain.build_id.as_deref(), Some("vx_9"));

    let mut live = parse(&[
        "xcloom",
        "preview",
        "--remote",
        "--live",
        "--build-id",
        "vx_keep",
    ]);
    apply_remote_preview_target(&mut live, &built);
    assert!(!live.persist);
    assert_eq!(live.build_id.as_deref(), Some("vx_keep"));

    assert!(Cli::try_parse_from(["xcloom", "preview", "--remote", "--target", "A.app"]).is_err());
}

#[test]
fn run_remote_flag_parses_and_excludes_local_only_options() {
    match Cli::try_parse_from(["xcloom", "run", "--remote", "--device", "sim"])
        .unwrap()
        .cmd
    {
        Commands::Run(r) => assert!(r.remote),
        _ => panic!("run"),
    }
    for argv in [
        vec!["xcloom", "run", "--remote", "--smoke"],
        vec!["xcloom", "run", "--remote", "--engine", "direct"],
    ] {
        assert!(Cli::try_parse_from(&argv).is_err(), "{argv:?}");
    }
    let args = remote_build_args(
        &request(Path::new("/tmp/DemoApp"), "https://cloud.example.com"),
        Path::new("/tmp/dl"),
    );
    assert!(args.remote && args.dirty && !args.local);
    assert_eq!(args.platform, "ios-simulator");
    assert_eq!(args.download_app.as_deref(), Some(Path::new("/tmp/dl")));
}

/// Records every request a remote `xcloom build --remote --json` makes.
async fn spawn_counting_remote() -> (Arc<Mutex<Vec<String>>>, String) {
    let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let record = |log: &Arc<Mutex<Vec<String>>>, line: &str| log.lock().unwrap().push(line.into());
    let (l1, l2, l3, l4, l5) = (
        log.clone(),
        log.clone(),
        log.clone(),
        log.clone(),
        log.clone(),
    );
    let app = Router::new()
        .route(
            "/v1/blobs/missing",
            post(move |Json(body): Json<Value>| async move {
                record(&l1, "POST /v1/blobs/missing");
                Json(json!({ "missing": body["hashes"] }))
            }),
        )
        .route(
            "/v1/blobs/batch",
            post(move || async move {
                record(&l2, "POST /v1/blobs/batch");
                StatusCode::OK
            }),
        )
        .route(
            "/v1/builds/manifest",
            post(move |Json(body): Json<Value>| async move {
                let kind = if body.get("inline_delta").is_some() {
                    "delta"
                } else {
                    "full"
                };
                record(&l3, &format!("POST /v1/builds/manifest ({kind})"));
                let n = l3.lock().unwrap().len();
                Json(json!({
                    "build_id": format!("vx_20261130_c{n:02}"),
                    "status": "queued",
                    "source_manifest_id": format!("sm_{n:02}"),
                }))
            }),
        )
        .route(
            "/v1/builds/{id}/stream",
            get(move |AxPath(id): AxPath<String>| async move {
                record(&l4, "GET /v1/builds/:id/stream");
                let done = json!({ "build_id": id, "status": "succeeded", "total_seconds": 1.0 });
                (
                    [("content-type", "text/event-stream")],
                    sse(&[("done", done)]),
                )
            }),
        )
        // The client's connection warm-up is not an API call; it is covered in
        // `remote_build_tests.rs`.
        .route("/health", get(|| async { "ok" }))
        .fallback(move |req: axum::extract::Request| async move {
            record(&l5, &format!("{} {}", req.method(), req.uri().path()));
            StatusCode::NOT_FOUND
        });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (log, format!("http://{addr}"))
}

/// A warm remote build (inline delta) is one manifest POST and one SSE stream: the `done` frame
/// carries the final build document, so there is no status GET, `whoami`, or blob check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn warm_remote_build_json_makes_one_post_and_one_stream() {
    let td = tempfile::tempdir().unwrap();
    let repo = demo_repo(td.path());
    let (log, url) = spawn_counting_remote().await;
    let mut args = remote_build_args(&request(&repo, &url), td.path());
    args.download_app = None;

    let cold = crate::build_flow::run_build_flow(&args, "build")
        .await
        .unwrap();
    assert_eq!(cold["status"], "succeeded");
    assert_eq!(
        std::mem::take(&mut *log.lock().unwrap()),
        [
            "POST /v1/blobs/missing",
            "POST /v1/blobs/batch",
            "POST /v1/builds/manifest (full)",
            "GET /v1/builds/:id/stream",
        ]
    );

    fs::write(repo.join("Sources/App.swift"), "print(\"hi again\")\n").unwrap();
    let warm = crate::build_flow::run_build_flow(&args, "build")
        .await
        .unwrap();
    assert_eq!(warm["status"], "succeeded");
    assert_eq!(warm["ok"], true);
    assert_eq!(
        *log.lock().unwrap(),
        [
            "POST /v1/builds/manifest (delta)",
            "GET /v1/builds/:id/stream"
        ]
    );
}
