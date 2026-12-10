use super::artifact_download::download_and_unpack_unsigned_app_with_cap;
use super::artifact_download::validate_presigned_download_url;
use super::event_stream::{sse_reconnect_skips_backoff, SseParser};
use super::*;
use xcloom_test_support::PlistWriteNoSyncExt;

#[test]
fn remote_requested_only_with_explicit_intent() {
    let base = BuildArgs::default();
    assert!(
        !remote_requested(&base, ""),
        "a saved login alone stays local"
    );
    assert!(remote_requested(&base, "ios-main"), "repo slot");
    let flag = BuildArgs {
        remote: true,
        ..Default::default()
    };
    assert!(remote_requested(&flag, ""));
    let slot = BuildArgs {
        slot: "ios-pr".into(),
        ..Default::default()
    };
    assert!(remote_requested(&slot, ""));
    let url = BuildArgs {
        url: "https://ci.example.internal".into(),
        ..Default::default()
    };
    assert!(remote_requested(&url, ""));
    assert_eq!(
        remote_request_reason(&base, "default").as_deref(),
        Some("\"slot\": \"default\" in .xcloom.json")
    );
    assert_eq!(
        remote_request_reason(&slot, "ios-main").as_deref(),
        Some("--slot ios-pr"),
        "the command line wins over the repository config"
    );
    // `--dry-run` prints this reason; a password in `--url` never appears in it.
    for secret in ["s3cr'et3", "pw]et5", "pw\"et6", "pw>et7"] {
        let with_password = BuildArgs {
            url: format!("https://ci:{secret}@example.invalid/"),
            ..Default::default()
        };
        assert_eq!(
            remote_request_reason(&with_password, "").as_deref(),
            Some("--url https://<redacted>@example.invalid/"),
            "{secret}"
        );
    }
}
#[cfg(target_os = "macos")]
use crate::{Cli, Commands};
#[cfg(target_os = "macos")]
use clap::Parser;

#[test]
fn direct_engine_failure_json_matches_structured_schema_and_parses_diagnostics() {
    let repo = Path::new("/work/food-truck");
    let err_msg = "\
swiftc (Food_Truck) failed (exit Some(1)):
/work/food-truck/App/OrderView.swift:12:47: warning: deprecated API
/work/food-truck/App/LiveActivity.swift:24:11: error: 'ActivityContent' is unavailable in macOS
let content = ActivityContent(state: state)
              ^~~~~~~~~~~~~~~
";
    let payload = format_local_build_failure_json(
        "build",
        "auto",
        "direct",
        None,
        "Food Truck",
        "macos",
        1.42,
        repo,
        "build_failed",
        err_msg,
    );
    assert_eq!(payload["ok"], json!(false));
    assert_eq!(payload["status"], json!("failed"));
    assert_eq!(payload["build_id"], json!("local_direct"));
    assert_eq!(payload["engine"], json!("direct"));
    assert_eq!(payload["engine_requested"], json!("auto"));
    assert_eq!(payload["scheme"], json!("Food Truck"));
    assert_eq!(payload["platform"], json!("macos"));
    assert!(payload["total_seconds"].as_f64().is_some_and(|t| t > 1.0));
    assert_eq!(payload["error"]["code"], json!("build_failed"));
    assert_eq!(payload["error"]["exit_code"], json!(EXIT_FAILURE));
    assert!(payload["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("ActivityContent"));
    let diags = payload["diagnostics"]
        .as_array()
        .expect("diagnostics must be an array");
    assert_eq!(diags.len(), 2);
    assert_eq!(diags[0]["severity"], json!("error"));
    assert_eq!(diags[0]["file"], json!("App/LiveActivity.swift"));
    assert_eq!(diags[0]["line"], json!(24));
    assert_eq!(diags[1]["severity"], json!("warning"));

    // Non-direct failure must NOT hardcode `build_id: "local_direct"` and preserves `engine_requested`.
    let non_direct = format_local_build_failure_json(
        "build",
        "auto",
        "xcodebuild",
        Some("unsupported build rule"),
        "Food Truck",
        "ios-simulator",
        0.5,
        repo,
        "build_failed",
        "xcodebuild exited 65",
    );
    assert_eq!(non_direct["ok"], json!(false));
    assert_eq!(non_direct["engine"], json!("xcodebuild"));
    assert_eq!(non_direct["engine_requested"], json!("auto"));
    assert_eq!(
        non_direct["engine_fallback_reason"],
        json!("unsupported build rule")
    );
    assert!(
        non_direct.get("build_id").is_none(),
        "non-direct failure must not hardcode build_id=local_direct: {non_direct}"
    );
    assert_eq!(non_direct["error"]["code"], json!("build_failed"));
    assert_eq!(non_direct["error"]["exit_code"], json!(EXIT_FAILURE));
    assert_eq!(
        non_direct["error"]["message"],
        json!("xcodebuild exited 65")
    );
}

#[test]
fn normalize_local_build_failure_upgrades_string_error_and_drops_bogus_build_id() {
    let mut doc = json!({
        "ok": false,
        "build_id": "local_direct",
        "status": "failed",
        "engine": "xcodebuild",
        "engine_requested": "auto",
        "diagnostics": [],
        "error": "compile error",
    });
    normalize_local_build_failure_json(&mut doc, "build_failed");
    assert_eq!(doc["ok"], json!(false));
    assert!(doc.get("build_id").is_none());
    assert_eq!(doc["engine_requested"], json!("auto"));
    assert_eq!(
        doc["error"],
        json!({
            "code": "build_failed",
            "message": "compile error",
            "exit_code": EXIT_FAILURE,
        })
    );
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn run_build_flow_json_direct_engine_failure_returns_structured_failure_payload() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("BrokenDirectApp");
    let proj = repo.join("BrokenDirectApp.xcodeproj");
    fs::create_dir_all(&proj).unwrap();
    // Deliberately broken/empty project.pbxproj so Direct Engine fails deterministically
    // without spawning any external tools or booting any simulator.
    fs::write(
        proj.join("project.pbxproj"),
        "// !$*UTF8*$!\n{ objects = {}; }\n",
    )
    .unwrap();

    let cli = Cli::try_parse_from([
        "xcloom",
        "build",
        "--local",
        "--engine",
        "direct",
        "--platform",
        "ios-simulator",
        "--scheme",
        "BrokenDirectApp",
        "--json",
        "--repo",
        repo.to_str().unwrap(),
    ])
    .unwrap();
    let Commands::Build(b) = cli.cmd else {
        panic!("expected Commands::Build");
    };
    let bargs = b.to_build_args(cli.json);
    let payload = run_build_flow(&bargs, "build")
        .await
        .expect("direct engine failure under --json must return structured failure JSON");

    assert_eq!(payload["ok"], json!(false), "{payload}");
    assert_eq!(payload["status"], json!("failed"), "{payload}");
    assert_eq!(payload["engine"], json!("direct"), "{payload}");
    assert_eq!(payload["engine_requested"], json!("direct"), "{payload}");
    assert_eq!(payload["scheme"], json!("BrokenDirectApp"), "{payload}");
    assert_eq!(payload["platform"], json!("ios-simulator"), "{payload}");
    assert!(payload["total_seconds"].as_f64().is_some(), "{payload}");
    assert!(payload["diagnostics"].is_array(), "{payload}");
    assert_eq!(
        payload["error"]["exit_code"],
        json!(EXIT_FAILURE),
        "{payload}"
    );
    assert!(
        payload["error"]["code"]
            .as_str()
            .is_some_and(|s| !s.trim().is_empty()),
        "expected non-empty error.code in structured payload: {payload}"
    );
    assert!(
        payload["error"]["message"]
            .as_str()
            .is_some_and(|s| !s.trim().is_empty()),
        "expected non-empty error.message in structured payload: {payload}"
    );
}

#[test]
fn resolve_local_pipeline_error_engine_uses_typed_wrapper_not_string_heuristic() {
    use xcloom_worker::{LocalBuildEngine, LocalPipelineEngineError};

    // Direct typed error with NO `XCLOOM-DIRECT-` substring must still resolve to `"direct"`.
    let direct_err = anyhow::Error::new(LocalPipelineEngineError::new(
        LocalBuildEngine::Direct,
        None,
        anyhow::anyhow!("plain direct signing error"),
    ));
    assert_eq!(
        resolve_local_pipeline_error_engine(LocalBuildEngine::Auto, &direct_err),
        ("direct", None)
    );
    assert_eq!(format!("{direct_err:#}"), "plain direct signing error");

    // Xcodebuild typed error mentioning `XCLOOM-DIRECT-` must still resolve to `"xcodebuild"`
    // and carry the fallback reason.
    let xc_err = anyhow::Error::new(LocalPipelineEngineError::new(
        LocalBuildEngine::Xcodebuild,
        Some("Podfile present".to_string()),
        anyhow::anyhow!("compiler note referencing XCLOOM-DIRECT-FOO"),
    ));
    assert_eq!(
        resolve_local_pipeline_error_engine(LocalBuildEngine::Auto, &xc_err),
        ("xcodebuild", Some("Podfile present"))
    );

    // Untyped error under Auto mentioning `XCLOOM-DIRECT-` must stay `"auto"` (heuristic gone).
    let untyped = anyhow::anyhow!("XCLOOM-DIRECT-FAKE in untyped error");
    assert_eq!(
        resolve_local_pipeline_error_engine(LocalBuildEngine::Auto, &untyped),
        ("auto", None)
    );
}

#[test]
fn local_cloud_report_token_precedence_and_json_error_surface() {
    assert_eq!(
        resolve_local_cloud_report_token(Some(" cas_flag "), Some("cli_flag"), Some("env_cas"))
            .as_deref(),
        Some("cas_flag")
    );
    assert_eq!(
        resolve_local_cloud_report_token(None, Some(" cli_flag "), Some("env_cas")).as_deref(),
        Some("cli_flag")
    );
    assert_eq!(
        resolve_local_cloud_report_token(None, Some("  "), Some(" env_cas ")).as_deref(),
        Some("env_cas")
    );
    assert_eq!(resolve_local_cloud_report_token(None, None, Some("")), None);

    let mut ok_doc = json!({"status": "succeeded"});
    apply_cloud_build_report_result(&mut ok_doc, Ok(json!({"cloud_build_id": "b_1"})), true);
    assert_eq!(ok_doc["cloud_build"]["cloud_build_id"], "b_1");
    assert!(ok_doc.get("cloud_build_error").is_none());

    let mut err_doc = json!({"status": "succeeded"});
    apply_cloud_build_report_result(
        &mut err_doc,
        Err(anyhow::anyhow!(
            "POST /v1/builds/record failed (401 Unauthorized): invalid slot token"
        )),
        true,
    );
    assert!(err_doc.get("cloud_build").is_none());
    assert!(
        err_doc["cloud_build_error"]
            .as_str()
            .is_some_and(|s| s.contains("401 Unauthorized") && s.contains("invalid slot token")),
        "expected explicit cloud_build_error under --json: {err_doc}"
    );
}

#[test]
fn format_summary_surfaces_mac_seconds_when_present_and_omits_when_absent() {
    let with_mac = json!({
        "build_id": "b_remote_1",
        "status": "succeeded",
        "mode": "build",
        "total_seconds": 6.4,
        "mac_seconds": 0.42,
        "cache_hits": 12,
        "cache_misses": 0,
    });
    let s_with = format_summary(&with_mac);
    assert!(
        s_with.contains("| mac 0.42s"),
        "expected mac_seconds in summary: {s_with}"
    );

    let with_extra_mac = json!({
        "build_id": "b_remote_2",
        "status": "succeeded",
        "mode": "build",
        "total_seconds": 3.1,
        "extra": { "mac_seconds": 1.25 },
    });
    assert!(format_summary(&with_extra_mac).contains("| mac 1.25s"));

    let without_mac = json!({
        "build_id": "local_direct",
        "status": "succeeded",
        "mode": "build",
        "total_seconds": 2.0,
    });
    assert!(!format_summary(&without_mac).contains("| mac "));

    let with_dl = json!({
        "build_id": "b_remote_dl",
        "status": "succeeded",
        "mode": "build",
        "total_seconds": 4.2,
        "downloaded_app_path": "/tmp/out/Demo.app",
    });
    assert!(format_summary(&with_dl).contains("downloaded app: /tmp/out/Demo.app"));
}

#[tokio::test]
async fn download_app_sets_return_unsigned_app_and_unpacks_confined_with_size_cap() {
    use axum::routing::get;
    use axum::{http::StatusCode, Router};

    let args = BuildArgs {
        download_app: Some(PathBuf::from("/tmp/out")),
        ..Default::default()
    };
    let mf_build = build_remote_manifest_body(
        "demo",
        "build",
        "HEAD",
        "DemoApp",
        "",
        &[],
        json!({}),
        None,
        &args,
    );
    assert_eq!(mf_build["extra"]["return_unsigned_app"], json!(true));
    let mf_archive = build_remote_manifest_body(
        "demo",
        "archive",
        "HEAD",
        "DemoApp",
        "",
        &[],
        json!({}),
        None,
        &args,
    );
    assert!(mf_archive["extra"].get("return_unsigned_app").is_none());

    // Pack a valid unsigned .app zip using pack_directory_to_ipa_zip.
    let td = tempfile::tempdir().unwrap();
    let src_stage = td.path().join("src_stage");
    let app_src = src_stage.join("DemoApp.app");
    fs::create_dir_all(&app_src).unwrap();
    fs::write(app_src.join("Info.plist"), b"<plist/>").unwrap();
    fs::write(app_src.join("DemoApp"), b"\xcf\xfa\xed\xfe").unwrap();
    let good_zip_path = td.path().join("DemoApp.app.zip");
    xcloom_pack::zip_parallel::pack_directory_to_ipa_zip(
        &src_stage,
        &["DemoApp.app"],
        &good_zip_path,
    )
    .unwrap();
    let good_zip = fs::read(&good_zip_path).unwrap();

    let z_ok = good_zip.clone();
    let router = Router::new()
        .route(
            "/v1/builds/b_ok/artifact",
            get(move || {
                let data = z_ok.clone();
                async move { (StatusCode::OK, data) }
            }),
        )
        .route(
            "/v1/builds/b_big/artifact",
            get(|| async { (StatusCode::OK, vec![0u8; 2048]) }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let out_dir = td.path().join("unpacked");
    let dl = NoRedirectClient::loopback();
    let app_path =
        download_and_unpack_unsigned_app(&dl, &format!("{base}/"), "tok_1", "b_ok", &out_dir)
            .await
            .unwrap();
    assert_eq!(app_path, out_dir.join("DemoApp.app"));
    assert!(app_path.join("Info.plist").is_file());
    assert!(app_path.join("DemoApp").is_file());

    // Exceeding byte cap fails cleanly before unpacking.
    let cap_err = download_and_unpack_unsigned_app_with_cap(
        &dl,
        &base,
        "tok_1",
        "b_big",
        &td.path().join("cap_out"),
        512,
    )
    .await
    .unwrap_err();
    assert!(format!("{cap_err:#}").contains("exceeds 512 byte limit"));

    srv.abort();
}

#[test]
fn format_stream_status_line_handles_queued_running_and_terminal_payloads() {
    // Queued with ETA.
    let q_eta = json!({
        "status": "queued",
        "queue_info": {
            "position": 2,
            "total_queued": 5,
            "reason": "waiting_for_worker",
            "reason_detail": "Waiting for an available worker",
            "estimated_wait_seconds": 18.0
        }
    });
    assert_eq!(
        format_stream_status_line(&q_eta).as_deref(),
        Some("xcloom: queued #2/5 - Waiting for an available worker (~18s)")
    );

    // Queued without ETA (null or absent).
    let q_no_eta = json!({
        "status": "queued",
        "queue_info": {
            "position": 1,
            "total_queued": 3,
            "reason": "no_online_workers",
            "reason_detail": "No online workers are connected to the cluster",
            "estimated_wait_seconds": Value::Null
        }
    });
    assert_eq!(
        format_stream_status_line(&q_no_eta).as_deref(),
        Some("xcloom: queued #1/3 - No online workers are connected to the cluster")
    );

    // Queued missing position/total_queued falls back cleanly without broken rank.
    let q_minimal = json!({
        "status": "queued",
        "queue_info": {
            "reason_detail": "Slot paused"
        }
    });
    assert_eq!(
        format_stream_status_line(&q_minimal).as_deref(),
        Some("xcloom: queued - Slot paused")
    );

    // Queued without queue_info object returns None.
    assert_eq!(
        format_stream_status_line(&json!({ "status": "queued" })),
        None
    );

    // Running resolves explicit label from `phases` array first.
    let r_explicit = json!({
        "status": "running",
        "current_phase": "compile",
        "phases": [
            { "key": "source_sync", "label": "Source sync", "seconds": 0.4, "status": "done" },
            { "key": "compile", "label": "Compile & link", "seconds": 1.2, "status": "running" }
        ]
    });
    assert_eq!(
        format_stream_status_line(&r_explicit).as_deref(),
        Some("xcloom: [2] Compile & link (Source sync 0.4s)")
    );

    // Running falls back to known phase key label mapping when `phases` is absent.
    for (key, expected) in [
        ("source_sync", "xcloom: [1] Source sync"),
        ("cas_prefetch", "xcloom: [1] Cache prefetch"),
        ("compile", "xcloom: [1] Compile & link"),
        ("cas_push", "xcloom: [1] Cache push"),
        ("export", "xcloom: [1] Sign & export"),
        ("artifact_upload", "xcloom: [1] Artifact upload"),
    ] {
        assert_eq!(
            format_stream_status_line(&json!({
                "status": "running",
                "current_phase": key
            }))
            .as_deref(),
            Some(expected)
        );
    }

    // Running with empty/missing current_phase returns None.
    assert_eq!(
        format_stream_status_line(&json!({ "status": "running", "current_phase": "  " })),
        None
    );

    // Terminal & empty payloads return None.
    for payload in [
        json!({}),
        json!({ "status": "succeeded" }),
        json!({ "status": "failed" }),
        json!({ "status": "canceled" }),
    ] {
        assert_eq!(format_stream_status_line(&payload), None);
    }
}

#[test]
fn format_summary_surfaces_phases_breakdown_and_queue_info_without_breaking_legacy() {
    // Legacy payload without phases stays backwards compatible (no `phases:` line).
    let legacy = json!({
        "build_id": "b_legacy",
        "status": "succeeded",
        "mode": "build",
        "total_seconds": 2.4,
        "cache_hits": 8,
        "cache_misses": 2
    });
    let legacy_out = format_summary(&legacy);
    assert_eq!(legacy_out, "[OK] b_legacy in 2.4s | cache 8/10 (80.0%)");
    assert!(!legacy_out.contains("phases:"));

    // Payload with phases: zero-second queue is skipped when other phases exist,
    // `(metered)` tag is rendered for metered phase, and `app:` line still appears cleanly after.
    let with_phases = json!({
        "build_id": "b_ph_1",
        "status": "succeeded",
        "mode": "build",
        "total_seconds": 4.1,
        "mac_seconds": 3.25,
        "app_path": "/tmp/App.app",
        "phases": [
            { "key": "queue", "label": "Queue", "seconds": 0.01, "status": "done" },
            { "key": "source_sync", "label": "Source sync", "seconds": 0.35, "status": "done" },
            { "key": "compile", "label": "Compile & link", "seconds": 3.25, "status": "done", "metered": true },
            { "key": "cas_push", "label": "Cache push", "seconds": 0.42, "status": "done" }
        ]
    });
    let s_ph = format_summary(&with_phases);
    assert!(
        s_ph.contains(
            "\n  phases: source sync 0.35s · compile & link 3.25s (metered) · cache push 0.42s"
        ),
        "unexpected phases line: {s_ph}"
    );
    assert!(
        !s_ph.contains("queue 0.01s"),
        "near-zero queue should be omitted when other phases exist: {s_ph}"
    );
    assert!(s_ph.ends_with("\n  app: /tmp/App.app"), "{s_ph}");

    // Failed phase includes `[failed]` tag (and preserves non-zero queue).
    let failed = json!({
        "build_id": "b_ph_fail",
        "status": "failed",
        "mode": "build",
        "total_seconds": 2.1,
        "phases": [
            { "key": "queue", "label": "Queue", "seconds": 0.60, "status": "done" },
            { "key": "source_sync", "label": "Source sync", "seconds": 0.30, "status": "done" },
            { "key": "compile", "label": "Compile & link", "seconds": 1.20, "status": "failed", "metered": true }
        ]
    });
    let s_fail = format_summary(&failed);
    assert!(
        s_fail.contains(
            "\n  phases: queue 0.60s · source sync 0.30s · compile & link 1.20s (metered) [failed]"
        ),
        "unexpected failed phases line: {s_fail}"
    );

    // Queued build summary includes queue rank & reason plus running queue phase.
    let queued = json!({
        "build_id": "b_q_1",
        "status": "queued",
        "mode": "build",
        "total_seconds": 0.0,
        "queue_info": {
            "position": 2,
            "total_queued": 5,
            "reason": "waiting_for_worker",
            "reason_detail": "Waiting for an available worker",
            "estimated_wait_seconds": Value::Null
        },
        "phases": [
            { "key": "queue", "label": "Queue", "seconds": 0.0, "status": "running" }
        ]
    });
    let s_q = format_summary(&queued);
    assert!(
        s_q.contains("| queue #2/5 (waiting_for_worker)"),
        "expected queue rank & reason in summary: {s_q}"
    );
    assert!(
        s_q.contains("\n  phases: queue 0.00s [running]"),
        "solo queue phase must remain visible: {s_q}"
    );
}

#[tokio::test]
async fn stream_build_handles_status_log_and_done_sse_events() {
    use axum::response::sse::{Event, Sse};
    use axum::routing::get;
    use axum::Router;
    use std::convert::Infallible;

    let router = Router::new().route(
        "/v1/builds/b_sse/stream",
        get(|| async {
            let events: Vec<Result<Event, Infallible>> = vec![
                Ok(Event::default().event("status").data(
                    json!({
                        "status": "queued",
                        "queue_info": {
                            "position": 1,
                            "total_queued": 2,
                            "reason": "waiting_for_worker",
                            "reason_detail": "Waiting for an available worker",
                            "estimated_wait_seconds": 12.0
                        }
                    })
                    .to_string(),
                )),
                // Duplicate status event must be safely handled/deduplicated.
                Ok(Event::default().event("status").data(
                    json!({
                        "status": "queued",
                        "queue_info": {
                            "position": 1,
                            "total_queued": 2,
                            "reason": "waiting_for_worker",
                            "reason_detail": "Waiting for an available worker",
                            "estimated_wait_seconds": 12.0
                        }
                    })
                    .to_string(),
                )),
                Ok(Event::default().event("status").data(
                    json!({
                        "status": "running",
                        "current_phase": "compile"
                    })
                    .to_string(),
                )),
                Ok(Event::default()
                    .event("log")
                    .data(json!({ "line": "compiling Demo.swift" }).to_string())),
                Ok(Event::default().event("done").data(
                    json!({
                        "build_id": "b_sse",
                        "status": "succeeded",
                        "total_seconds": 1.5
                    })
                    .to_string(),
                )),
            ];
            Sse::new(futures_util::stream::iter(events))
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let http = xcloom_core::http_client::loopback_client();
    let res = stream_build(&http, &base, "tok", "b_sse", false)
        .await
        .unwrap();
    assert_eq!(res["build_id"], json!("b_sse"));
    assert_eq!(res["status"], json!("succeeded"));

    let res_quiet = stream_build(&http, &base, "tok", "b_sse", true)
        .await
        .unwrap();
    assert_eq!(res_quiet["status"], json!("succeeded"));

    srv.abort();
}

#[test]
fn rewrite_tunneled_url_handles_ipv6_default_ports_scheme_and_path_prefix() {
    assert_eq!(
        rewrite_tunneled_url("http://127.0.0.1:1924", 44001).unwrap(),
        Some((1924, "http://127.0.0.1:44001".to_string()))
    );
    assert_eq!(
        rewrite_tunneled_url("http://[::1]:1924", 44002).unwrap(),
        Some((1924, "http://127.0.0.1:44002".to_string()))
    );
    assert_eq!(
        rewrite_tunneled_url("https://[::1]/cluster/api/", 44003).unwrap(),
        Some((443, "https://127.0.0.1:44003/cluster/api".to_string()))
    );
    assert_eq!(
        rewrite_tunneled_url("http://localhost", 44004).unwrap(),
        Some((80, "http://127.0.0.1:44004".to_string()))
    );
    assert_eq!(
        rewrite_tunneled_url("https://ci.example.com/api", 44005).unwrap(),
        None
    );
}

#[test]
fn build_status_is_success_for_wait_only_allows_queued_or_running_with_no_wait() {
    assert!(build_status_is_success_for_wait("succeeded", false));
    assert!(build_status_is_success_for_wait("dry_run", false));
    assert!(!build_status_is_success_for_wait("queued", false));
    assert!(!build_status_is_success_for_wait("running", false));
    assert!(!build_status_is_success_for_wait("failed", false));
    assert!(!build_status_is_success_for_wait("canceled", false));
    assert!(!build_status_is_success_for_wait("timed_out", false));

    assert!(build_status_is_success_for_wait("queued", true));
    assert!(build_status_is_success_for_wait("running", true));
    assert!(build_status_is_success_for_wait("succeeded", true));
    assert!(!build_status_is_success_for_wait("failed", true));
}

#[tokio::test]
async fn explicit_remote_url_without_token_fails_loudly_instead_of_local_fallback() {
    let td = tempfile::tempdir().unwrap();
    // A host `XCLOOM_TOKEN` would be sent to the explicit URL instead of failing for want of one.
    let mut env = xcloom_test_support::EnvGuard::new();
    env.isolate_cloud(&td.path().join("cloud"));
    let repo = td.path().join("EmptyRepo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("App.swift"), "let x = 1\n").unwrap();
    let args = BuildArgs {
        repo: repo.display().to_string(),
        url: "https://unauthenticated-ci.example.invalid".to_string(),
        ..Default::default()
    };
    let err = run_build_flow(&args, "build")
        .await
        .expect_err("explicit --url without token must fail loudly, not fall back locally");
    let msg = format!("{err:#}");
    assert!(
        xcloom_core::config::LoginRequired::find(&err).is_some()
            && msg.contains("no access token for https://unauthenticated-ci.example.invalid"),
        "expected missing-token error instead of local-project fallback, got: {msg}"
    );
}

#[tokio::test]
async fn sse_premature_eof_polls_to_terminal_and_fails_nonzero_when_unreachable() {
    use axum::http::StatusCode;
    use axum::response::sse::{Event, Sse};
    use axum::routing::get;
    use axum::{Json, Router};
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let poll_count = Arc::new(AtomicUsize::new(0));
    let pc = poll_count.clone();
    let router = Router::new()
        // Premature SSE EOF: sends one status event and closes without `done`.
        .route(
            "/v1/builds/b_recover/stream",
            get(|| async {
                let events: Vec<Result<Event, Infallible>> = vec![Ok(Event::default()
                    .event("status")
                    .data(json!({ "status": "running", "current_phase": "compile" }).to_string()))];
                Sse::new(futures_util::stream::iter(events))
            }),
        )
        .route(
            "/v1/builds/b_recover",
            get(move || {
                let pc = pc.clone();
                async move {
                    let n = pc.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        Json(json!({ "build_id": "b_recover", "status": "running" }))
                    } else {
                        Json(json!({ "build_id": "b_recover", "status": "succeeded", "total_seconds": 3.0 }))
                    }
                }
            }),
        )
        // Premature SSE EOF followed by server 503 errors MUST bail non-zero!
        .route(
            "/v1/builds/b_drop/stream",
            get(|| async {
                let events: Vec<Result<Event, Infallible>> = vec![Ok(Event::default()
                    .event("status")
                    .data(json!({ "status": "running" }).to_string()))];
                Sse::new(futures_util::stream::iter(events))
            }),
        )
        .route(
            "/v1/builds/b_drop",
            get(|| async { (StatusCode::SERVICE_UNAVAILABLE, "backend down") }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let http = xcloom_core::http_client::loopback_client();
    let recovered = stream_build_with_policy(
        &http,
        &base,
        "tok",
        "b_recover",
        true,
        Duration::from_millis(10),
        Duration::from_millis(20),
        3,
        Some(5),
        &mut crate::client_phases::QueueObserver::default(),
    )
    .await
    .expect("premature SSE EOF must recover via polling until terminal status");
    assert_eq!(recovered["status"], json!("succeeded"));

    let dropped_err = stream_build_with_policy(
        &http,
        &base,
        "tok",
        "b_drop",
        true,
        Duration::from_millis(10),
        Duration::from_millis(20),
        2,
        Some(5),
        &mut crate::client_phases::QueueObserver::default(),
    )
    .await
    .expect_err("unreachable build server after premature SSE EOF must fail non-zero");
    assert!(
        dropped_err.to_string().contains("lost connection"),
        "{dropped_err}"
    );

    srv.abort();
}

#[test]
fn inject_github_actions_metadata_handles_valid_invalid_and_overrides() {
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let env_from = |pairs: &[(&str, &str)]| {
        let map: std::collections::HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |k: &str| map.get(k).cloned()
    };

    // Valid GITHUB_REPOSITORY + refs/pull/42/merge + 40-char GITHUB_SHA + GITHUB_BASE_REF + GITHUB_HEAD_REF.
    let mut extra = json!({ "repo_name": "demo", "commit_sha": "" });
    inject_github_actions_metadata(
        &mut extra,
        env_from(&[
            ("GITHUB_REPOSITORY", "acme/demo-app.ios"),
            ("GITHUB_REF", "refs/pull/42/merge"),
            ("GITHUB_SHA", sha),
            ("GITHUB_BASE_REF", "main"),
            ("GITHUB_HEAD_REF", "feat/pr-42"),
        ]),
    );
    assert_eq!(extra["github_repo"], json!("acme/demo-app.ios"));
    assert_eq!(extra["pr_number"], json!(42));
    assert_eq!(extra["commit_sha"], json!(sha));
    assert_eq!(extra["base_branch"], json!("main"));
    assert_eq!(extra["branch"], json!("feat/pr-42"));

    // refs/pull/<n>/head is also accepted.
    let mut head_extra = json!({});
    inject_github_actions_metadata(
        &mut head_extra,
        env_from(&[("GITHUB_REF", "refs/pull/77/head")]),
    );
    assert_eq!(head_extra["pr_number"], json!(77));

    // XCLOOM_PR_NUMBER overrides GITHUB_REF.
    let mut override_extra = json!({});
    inject_github_actions_metadata(
        &mut override_extra,
        env_from(&[
            ("XCLOOM_PR_NUMBER", "108"),
            ("GITHUB_REF", "refs/pull/42/merge"),
        ]),
    );
    assert_eq!(override_extra["pr_number"], json!(108));

    // Invalid XCLOOM_PR_NUMBER falls back to GITHUB_REF.
    let mut fallback_extra = json!({});
    inject_github_actions_metadata(
        &mut fallback_extra,
        env_from(&[
            ("XCLOOM_PR_NUMBER", "0"),
            ("GITHUB_REF", "refs/pull/19/merge"),
        ]),
    );
    assert_eq!(fallback_extra["pr_number"], json!(19));

    // Invalid GITHUB_REPOSITORY values are rejected; invalid SHA / non-PR ref ignored.
    for bad_repo in [
        "",
        "acme",
        "../evil",
        "acme/..",
        "acme/demo/extra",
        "acme/bad repo",
        "/acme/demo",
        "acme/demo/",
        "acme\\demo",
    ] {
        let mut bad_extra = json!({});
        inject_github_actions_metadata(
            &mut bad_extra,
            env_from(&[
                ("GITHUB_REPOSITORY", bad_repo),
                ("GITHUB_REF", "refs/heads/main"),
                ("GITHUB_SHA", "not-a-40-char-hex-sha"),
            ]),
        );
        assert!(
            bad_extra.get("github_repo").is_none(),
            "must reject invalid GITHUB_REPOSITORY={bad_repo:?}: {bad_extra}"
        );
        assert!(bad_extra.get("pr_number").is_none());
        assert!(bad_extra.get("commit_sha").is_none());
    }

    // XCLOOM_COMMIT_SHA (PR head SHA) overrides GITHUB_SHA (synthetic merge commit), while invalid falls back.
    let pr_head_sha = "1111111111222222222233333333334444444444";
    let mut sha_override = json!({});
    inject_github_actions_metadata(
        &mut sha_override,
        env_from(&[("XCLOOM_COMMIT_SHA", pr_head_sha), ("GITHUB_SHA", sha)]),
    );
    assert_eq!(sha_override["commit_sha"], json!(pr_head_sha));

    let mut sha_fallback = json!({});
    inject_github_actions_metadata(
        &mut sha_fallback,
        env_from(&[("XCLOOM_COMMIT_SHA", "not-a-sha"), ("GITHUB_SHA", sha)]),
    );
    assert_eq!(sha_fallback["commit_sha"], json!(sha));

    // HTTP 524 and 503 return actionable human diagnostics instead of raw unknown status text.
    let err_524 = format_remote_http_error(
        reqwest::StatusCode::from_u16(524).unwrap(),
        "error code: 524",
    );
    assert!(
        err_524
            .to_string()
            .contains("timed out behind the edge proxy (HTTP 524)"),
        "{err_524}"
    );
    assert_eq!(MAX_UPLOAD_BATCH_FILES, 128);

    // Pre-existing non-empty github_repo and commit_sha are preserved.
    let existing_sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let mut preset = json!({
        "github_repo": "existing/repo",
        "commit_sha": existing_sha,
        "pr_number": 5,
    });
    inject_github_actions_metadata(
        &mut preset,
        env_from(&[
            ("GITHUB_REPOSITORY", "other/repo"),
            ("GITHUB_REF", "refs/pull/99/merge"),
            ("GITHUB_SHA", sha),
        ]),
    );
    assert_eq!(preset["github_repo"], json!("existing/repo"));
    assert_eq!(preset["commit_sha"], json!(existing_sha));
    assert_eq!(preset["pr_number"], json!(5));
}

#[test]
fn sse_parser_handles_id_before_and_after_data_comments_and_partial_chunks() {
    let mut parser = SseParser::default();
    // 1. `id:` before `data:`, comment lines, CRLF endings, and split across chunks.
    let f1 = parser.push_chunk(b": keep-alive\r\nid: 42\r\nevent: log\r\ndata: {\"line\":");
    assert!(f1.is_empty(), "incomplete frame must not dispatch yet");
    let f2 = parser.push_chunk(b"\"hello\"}\r\n\r\n");
    assert_eq!(f2.len(), 1);
    assert_eq!(f2[0].id.as_deref(), Some("42"));
    assert_eq!(f2[0].event, "log");
    assert_eq!(f2[0].data, r#"{"line":"hello"}"#);

    // 2. `id:` AFTER `data:` (axum Event::default().event(...).data(...).id(...) order).
    let f3 = parser.push_chunk(b"event: log\ndata: {\"line\":\"second\"}\nid: 84\n\n");
    assert_eq!(f3.len(), 1);
    assert_eq!(f3[0].id.as_deref(), Some("84"));
    assert_eq!(f3[0].event, "log");
    assert_eq!(f3[0].data, r#"{"line":"second"}"#);

    // 3. Truncated frame without blank line is NOT dispatched by push_chunk (preserves prior id).
    let f4 = parser.push_chunk(b"id: 120\nevent: log\ndata: {\"line\":\"cut");
    assert!(f4.is_empty());

    // 4. Clean EOF flush emits complete pending frame without trailing blank line.
    let mut eof_parser = SseParser::default();
    assert!(eof_parser
        .push_chunk(b"id: 200\nevent: done\ndata: {\"status\":\"succeeded\"}\n")
        .is_empty());
    let flushed = eof_parser.finish();
    assert_eq!(flushed.len(), 1);
    assert_eq!(flushed[0].id.as_deref(), Some("200"));
    assert_eq!(flushed[0].event, "done");
    assert_eq!(flushed[0].data, r#"{"status":"succeeded"}"#);
}

#[tokio::test]
async fn sse_reconnect_attaches_last_event_id_header_and_resumes_to_done() {
    use axum::http::HeaderMap;
    use axum::response::sse::{Event, Sse};
    use axum::routing::get;
    use axum::{Json, Router};
    use std::convert::Infallible;
    use std::sync::{Arc, Mutex};

    let seen_headers: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let sh = seen_headers.clone();
    let router = Router::new()
        .route(
            "/v1/builds/b_resume/stream",
            get(move |headers: HeaderMap| {
                let sh = sh.clone();
                async move {
                    let last_id = headers
                        .get("last-event-id")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let attempt = {
                        let mut guard = sh.lock().unwrap();
                        guard.push(last_id.clone());
                        guard.len()
                    };
                    if attempt == 1 {
                        // Emit 2 log events with byte-offset IDs and drop connection before `done`.
                        let events: Vec<Result<Event, Infallible>> = vec![
                            Ok(Event::default()
                                .id("16")
                                .event("log")
                                .data(json!({ "line": "step 1" }).to_string())),
                            Ok(Event::default()
                                .id("42")
                                .event("log")
                                .data(json!({ "line": "step 2" }).to_string())),
                        ];
                        Sse::new(futures_util::stream::iter(events))
                    } else {
                        // On reconnect, client MUST send Last-Event-ID: 42.
                        assert_eq!(last_id.as_deref(), Some("42"));
                        let events: Vec<Result<Event, Infallible>> = vec![
                            Ok(Event::default()
                                .id("84")
                                .event("log")
                                .data(json!({ "line": "step 3 resumed" }).to_string())),
                            Ok(Event::default().id("84").event("done").data(
                                json!({
                                    "build_id": "b_resume",
                                    "status": "succeeded",
                                    "total_seconds": 2.4
                                })
                                .to_string(),
                            )),
                        ];
                        Sse::new(futures_util::stream::iter(events))
                    }
                }
            }),
        )
        .route(
            "/v1/builds/b_resume",
            get(|| async {
                Json(json!({
                    "build_id": "b_resume",
                    "status": "running",
                    "current_phase": "compile"
                }))
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let http = xcloom_core::http_client::loopback_client();
    let done = stream_build_with_policy(
        &http,
        &base,
        "mock_tok_resume",
        "b_resume",
        true,
        Duration::from_millis(10),
        Duration::from_millis(20),
        3,
        Some(5),
        &mut crate::client_phases::QueueObserver::default(),
    )
    .await
    .expect("SSE reconnect with Last-Event-ID must resume cleanly");
    assert_eq!(done["build_id"], json!("b_resume"));
    assert_eq!(done["status"], json!("succeeded"));

    let recorded = seen_headers.lock().unwrap().clone();
    assert_eq!(recorded, vec![None, Some("42".to_string())]);

    srv.abort();
}

#[test]
fn validate_presigned_download_url_allows_https_and_loopback_only() {
    for ok in [
        "https://pub.r2.example/artifacts/org/b1.ipa?X-Amz-Signature=mock_sig",
        "http://127.0.0.1:1925/bucket/app.zip",
        "http://localhost:1925/bucket/app.zip",
        "http://[::1]:1925/bucket/app.zip",
    ] {
        validate_presigned_download_url(ok)
            .unwrap_or_else(|e| panic!("expected valid presigned download URL '{ok}': {e}"));
    }
    for bad in [
        "",
        "http://r2.example.com/bucket/app.zip",
        "http://169.254.169.254/latest/meta-data",
        "http://127.0.0.1.evil.invalid/app.zip",
        "http://localhost.evil.invalid/app.zip",
        "http://localhost@evil.invalid/app.zip",
        "https://user:pass@r2.example.com/app.zip",
        "file:///etc/passwd",
        "/v1/builds/b1/artifact",
        "//evil.invalid/app.zip",
    ] {
        assert!(
            validate_presigned_download_url(bad).is_err(),
            "expected disallowed presigned download URL '{bad}' to be rejected"
        );
    }
}

#[tokio::test]
async fn presigned_302_and_200_artifact_downloads_strip_auth_on_r2_hop_and_validate_kind() {
    use axum::extract::{Path as AxumPath, RawQuery};
    use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use axum::Router;
    use std::sync::{Arc, Mutex};

    // Pack a valid unsigned .app.zip fixture and a mock .ipa payload.
    let td = tempfile::tempdir().unwrap();
    let src_stage = td.path().join("src_stage");
    let app_src = src_stage.join("DemoApp.app");
    fs::create_dir_all(&app_src).unwrap();
    fs::write(app_src.join("Info.plist"), b"<plist/>").unwrap();
    fs::write(app_src.join("DemoApp"), b"\xcf\xfa\xed\xfe").unwrap();
    let app_zip_path = td.path().join("DemoApp.app.zip");
    xcloom_pack::zip_parallel::pack_directory_to_ipa_zip(
        &src_stage,
        &["DemoApp.app"],
        &app_zip_path,
    )
    .unwrap();
    let app_zip_bytes = fs::read(&app_zip_path).unwrap();
    let ipa_bytes: Vec<u8> = (0..65_536usize)
        .map(|i| ((i * 17 + 3) % 251) as u8)
        .collect();

    // 1. Mock R2 server: records every request's path + whether Authorization was sent.
    type R2Hit = (String, Option<String>);
    let r2_seen: Arc<Mutex<Vec<R2Hit>>> = Arc::new(Mutex::new(Vec::new()));
    let r2_seen_c = Arc::clone(&r2_seen);
    let r2_zip = app_zip_bytes.clone();
    let r2_ipa = ipa_bytes.clone();
    let r2_router = Router::new().route(
        "/signed/{name}",
        get(
            move |AxumPath(name): AxumPath<String>, headers: HeaderMap| {
                let r2_seen_c = Arc::clone(&r2_seen_c);
                let r2_zip = r2_zip.clone();
                let r2_ipa = r2_ipa.clone();
                async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    r2_seen_c.lock().unwrap().push((name.clone(), auth));
                    if name == "demo.app.zip" {
                        (StatusCode::OK, r2_zip).into_response()
                    } else if name == "demo.ipa" {
                        (StatusCode::OK, r2_ipa).into_response()
                    } else {
                        (StatusCode::NOT_FOUND, "missing").into_response()
                    }
                }
            },
        ),
    );
    let r2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let r2_base = format!("http://{}", r2_listener.local_addr().unwrap());
    let r2_srv = tokio::spawn(async move {
        let _ = axum::serve(r2_listener, r2_router).await;
    });

    // 2. Mock XCLoom control plane: verifies `?redirect=1` and Bearer token, returns 302/307/200.
    type CpHit = (String, Option<String>, Option<String>);
    let cp_seen: Arc<Mutex<Vec<CpHit>>> = Arc::new(Mutex::new(Vec::new()));
    let cp_seen_c = Arc::clone(&cp_seen);
    let r2_base_c = r2_base.clone();
    let direct_zip = app_zip_bytes.clone();
    let direct_ipa = ipa_bytes.clone();
    let cp_router = Router::new().route(
        "/v1/builds/{build_id}/artifact",
        get(
            move |AxumPath(build_id): AxumPath<String>,
                  RawQuery(query): RawQuery,
                  headers: HeaderMap| {
                let cp_seen_c = Arc::clone(&cp_seen_c);
                let r2_base_c = r2_base_c.clone();
                let direct_zip = direct_zip.clone();
                let direct_ipa = direct_ipa.clone();
                async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    cp_seen_c
                        .lock()
                        .unwrap()
                        .push((build_id.clone(), query.clone(), auth));
                    let mk_redir = |status: StatusCode, kind: &str, loc: String| {
                        let mut resp = status.into_response();
                        resp.headers_mut()
                            .insert(header::LOCATION, HeaderValue::from_str(&loc).unwrap());
                        resp.headers_mut().insert(
                            header::HeaderName::from_static("x-xcloom-artifact-kind"),
                            HeaderValue::from_str(kind).unwrap(),
                        );
                        resp
                    };
                    match build_id.as_str() {
                        "b_app_302" => mk_redir(
                            StatusCode::FOUND,
                            "app_bundle",
                            format!("{r2_base_c}/signed/demo.app.zip?X-Amz-Signature=mock_sig_app"),
                        ),
                        "b_ipa_302" => mk_redir(
                            StatusCode::FOUND,
                            "ipa",
                            format!("{r2_base_c}/signed/demo.ipa?X-Amz-Signature=mock_sig_ipa"),
                        ),
                        "b_ipa_307" => mk_redir(
                            StatusCode::TEMPORARY_REDIRECT,
                            "ipa",
                            format!("{r2_base_c}/signed/demo.ipa?X-Amz-Signature=mock_sig_307"),
                        ),
                        "b_wrong_kind_for_app" => mk_redir(
                            StatusCode::FOUND,
                            "ipa",
                            format!("{r2_base_c}/signed/demo.app.zip"),
                        ),
                        "b_wrong_kind_for_ipa" => mk_redir(
                            StatusCode::FOUND,
                            "app_bundle",
                            format!("{r2_base_c}/signed/demo.ipa"),
                        ),
                        "b_bad_http_redir" => mk_redir(
                            StatusCode::FOUND,
                            "ipa",
                            "http://evil.example.invalid/signed/demo.ipa".to_string(),
                        ),
                        "b_bad_http_app_redir" => mk_redir(
                            StatusCode::FOUND,
                            "app_bundle",
                            "http://evil.example.invalid/signed/demo.app.zip".to_string(),
                        ),
                        "b_ipa_200" => {
                            let mut resp = (StatusCode::OK, direct_ipa).into_response();
                            resp.headers_mut().insert(
                                header::HeaderName::from_static("x-xcloom-artifact-kind"),
                                HeaderValue::from_static("ipa"),
                            );
                            resp
                        }
                        "b_app_200" => {
                            let mut resp = (StatusCode::OK, direct_zip).into_response();
                            resp.headers_mut().insert(
                                header::HeaderName::from_static("x-xcloom-artifact-kind"),
                                HeaderValue::from_static("app_bundle"),
                            );
                            resp
                        }
                        _ => (StatusCode::NOT_FOUND, "not found").into_response(),
                    }
                }
            },
        ),
    );
    let cp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cp_base = format!("http://{}", cp_listener.local_addr().unwrap());
    let cp_srv = tokio::spawn(async move {
        let _ = axum::serve(cp_listener, cp_router).await;
    });

    // (a) 302 presigned unsigned .app.zip download -> unpacks cleanly, ZERO auth sent to R2.
    let dl = NoRedirectClient::loopback();
    let app_out_302 = td.path().join("app_302");
    let app_dir =
        download_and_unpack_unsigned_app(&dl, &cp_base, "mock-cli-tok", "b_app_302", &app_out_302)
            .await
            .expect("302 presigned app_bundle download must succeed");
    assert_eq!(app_dir, app_out_302.join("DemoApp.app"));
    assert!(app_dir.join("Info.plist").is_file());

    // (b) 302 and 307 presigned .ipa downloads -> `download_artifact` only accepts a
    //     `NoRedirectClient`, follows the validated Location itself, sends ZERO auth to R2,
    //     and streams exact bytes to disk.
    let ipa_out_302 = td.path().join("out_302.ipa");
    let n_302 = download_artifact(&dl, &cp_base, "mock-cli-tok", "b_ipa_302", &ipa_out_302)
        .await
        .expect("302 presigned IPA download must succeed");
    assert_eq!(n_302, ipa_bytes.len() as u64);
    assert_eq!(fs::read(&ipa_out_302).unwrap(), ipa_bytes);
    assert!(!ipa_out_302.with_extension("ipa.partial").exists());

    let ipa_out_307 = td.path().join("out_307.ipa");
    let n_307 = download_artifact(&dl, &cp_base, "mock-cli-tok", "b_ipa_307", &ipa_out_307)
        .await
        .expect("307 presigned IPA download must succeed");
    assert_eq!(n_307, ipa_bytes.len() as u64);
    assert_eq!(fs::read(&ipa_out_307).unwrap(), ipa_bytes);

    // (c) X-XCLoom-Artifact-Kind mismatch on 302 fails loudly BEFORE hitting R2.
    let r2_count_before_errors = r2_seen.lock().unwrap().len();
    assert_eq!(r2_count_before_errors, 3);

    let wrong_app = download_and_unpack_unsigned_app(
        &dl,
        &cp_base,
        "mock-cli-tok",
        "b_wrong_kind_for_app",
        &td.path().join("wrong_app"),
    )
    .await
    .expect_err("wrong X-XCLoom-Artifact-Kind on 302 must fail for app_bundle");
    assert!(
        format!("{wrong_app:#}").contains("expected 'app_bundle'"),
        "{wrong_app:#}"
    );

    let wrong_ipa = download_artifact(
        &dl,
        &cp_base,
        "mock-cli-tok",
        "b_wrong_kind_for_ipa",
        &td.path().join("wrong.ipa"),
    )
    .await
    .expect_err("wrong X-XCLoom-Artifact-Kind on 302 must fail for ipa");
    assert!(
        format!("{wrong_ipa:#}").contains("expected 'ipa'"),
        "{wrong_ipa:#}"
    );

    // (d) Non-loopback cleartext http:// redirect target is rejected for BOTH downloaders.
    let bad_ipa = download_artifact(
        &dl,
        &cp_base,
        "mock-cli-tok",
        "b_bad_http_redir",
        &td.path().join("bad_http.ipa"),
    )
    .await
    .expect_err("non-loopback http:// redirect must be rejected for ipa");
    assert!(
        format!("{bad_ipa:#}").contains("disallowed scheme/host"),
        "{bad_ipa:#}"
    );

    let bad_app = download_and_unpack_unsigned_app(
        &dl,
        &cp_base,
        "mock-cli-tok",
        "b_bad_http_app_redir",
        &td.path().join("bad_http_app"),
    )
    .await
    .expect_err("non-loopback http:// redirect must be rejected for app_bundle");
    assert!(
        format!("{bad_app:#}").contains("disallowed scheme/host"),
        "{bad_app:#}"
    );

    // None of the rejected redirects may ever hit R2!
    assert_eq!(r2_seen.lock().unwrap().len(), r2_count_before_errors);

    // (e) Direct 200 OK responses continue to work unchanged for BOTH downloaders.
    let ipa_out_200 = td.path().join("out_200.ipa");
    let n_200 = download_artifact(&dl, &cp_base, "mock-cli-tok", "b_ipa_200", &ipa_out_200)
        .await
        .expect("direct 200 OK IPA download must still succeed");
    assert_eq!(n_200, ipa_bytes.len() as u64);
    assert_eq!(fs::read(&ipa_out_200).unwrap(), ipa_bytes);

    let app_out_200 = td.path().join("app_200");
    let app_dir_200 =
        download_and_unpack_unsigned_app(&dl, &cp_base, "mock-cli-tok", "b_app_200", &app_out_200)
            .await
            .expect("direct 200 OK app_bundle download must still succeed");
    assert_eq!(app_dir_200, app_out_200.join("DemoApp.app"));

    // Assert every control-plane call carried `?redirect=1` and Bearer token.
    let cp_log = cp_seen.lock().unwrap().clone();
    assert!(!cp_log.is_empty());
    for (bid, query, auth) in &cp_log {
        assert_eq!(
            query.as_deref(),
            Some("redirect=1"),
            "missing ?redirect=1 on {bid}"
        );
        assert_eq!(
            auth.as_deref(),
            Some("Bearer mock-cli-tok"),
            "missing Bearer auth on control-plane request for {bid}"
        );
    }

    // Assert ZERO Authorization header ever reached the mock R2 server!
    let r2_log = r2_seen.lock().unwrap().clone();
    assert_eq!(r2_log.len(), 3);
    for (name, auth) in &r2_log {
        assert!(
            auth.is_none(),
            "Authorization header leaked to R2 on '{name}': {auth:?}"
        );
    }

    cp_srv.abort();
    r2_srv.abort();
}

#[tokio::test]
async fn upload_batch_or_fallback_retries_503_and_does_not_retry_400() {
    use axum::http::StatusCode;
    use axum::routing::post;
    use axum::Router;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    // The retry backoff (200 ms, then 600 ms) runs on tokio's clock; paused, it advances as soon
    // as the runtime is idle. No request is in flight while it sleeps: each 503 body is read
    // before the backoff starts.
    tokio::time::pause();
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_503 = attempts.clone();
    let app = Router::new().route(
        "/v1/blobs/batch",
        post(move || {
            let ctr = attempts_503.clone();
            async move {
                let n = ctr.fetch_add(1, Ordering::SeqCst);
                if n < 2 {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        r#"{"error":"r2 transient"}"#,
                    )
                } else {
                    (StatusCode::OK, r#"{"ok":true,"stored":1}"#)
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let http = xcloom_core::http_client::loopback_client();
    let item = vec![(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        b"hello-batch-retry".to_vec(),
    )];
    let started = tokio::time::Instant::now();
    upload_batch_or_fallback(&http, &base, "tok_retry", &item)
        .await
        .expect("upload_batch_or_fallback must retry transient 503 and succeed on 3rd attempt");
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    assert!(
        started.elapsed() >= Duration::from_millis(800),
        "both backoff delays must elapse between the attempts"
    );
    srv.abort();

    // Non-retryable 400 Bad Request must fail immediately on the 1st attempt.
    let bad_attempts = Arc::new(AtomicUsize::new(0));
    let bad_ctr = bad_attempts.clone();
    let bad_app = Router::new().route(
        "/v1/blobs/batch",
        post(move || {
            let ctr = bad_ctr.clone();
            async move {
                ctr.fetch_add(1, Ordering::SeqCst);
                (StatusCode::BAD_REQUEST, r#"{"error":"digest mismatch"}"#)
            }
        }),
    );
    let bad_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_base = format!("http://{}", bad_listener.local_addr().unwrap());
    let bad_srv = tokio::spawn(async move {
        let _ = axum::serve(bad_listener, bad_app).await;
    });
    let err = upload_batch_or_fallback(&http, &bad_base, "tok_bad", &item)
        .await
        .expect_err("400 Bad Request must not succeed");
    assert!(format!("{err:#}").contains("digest mismatch"), "{err:#}");
    assert_eq!(bad_attempts.load(Ordering::SeqCst), 1);
    bad_srv.abort();
}

#[tokio::test]
async fn upload_batch_fallback_put_blob_retries_transient_502_503() {
    use axum::http::StatusCode;
    use axum::routing::{post, put};
    use axum::Router;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let put_attempts = Arc::new(AtomicUsize::new(0));
    let put_ctr = put_attempts.clone();
    let app = Router::new()
        .route("/v1/blobs/batch", post(|| async { StatusCode::NOT_FOUND }))
        .route(
            "/v1/blobs/{h}",
            put(move || {
                let ctr = put_ctr.clone();
                async move {
                    match ctr.fetch_add(1, Ordering::SeqCst) {
                        0 => (StatusCode::BAD_GATEWAY, "restarting"),
                        1 => (StatusCode::SERVICE_UNAVAILABLE, "starting"),
                        _ => (StatusCode::OK, "ok"),
                    }
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let http = xcloom_core::http_client::loopback_client();
    let item = vec![(
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        b"fallback-put-blob-payload".to_vec(),
    )];
    let zero_retry = crate::cloud_http::RetryPolicy {
        attempts: 5,
        base_delay: Duration::ZERO,
        max_delay: Duration::ZERO,
    };
    upload_batch_or_fallback_with_policy(&http, &base, "tok_fb", &item, zero_retry)
        .await
        .expect("fallback PUT /v1/blobs/{h} must retry 502/503 and succeed");
    srv.abort();
    assert_eq!(put_attempts.load(Ordering::SeqCst), 3);
}

#[test]
fn remote_cas_auto_alone_never_counts_as_cloud_remote_cas() {
    let cloud = "https://cloud.example.test";
    // `--remote-cas auto` with no login: the pipeline reports no remote CAS URL.
    let local_only = json!({"status": "succeeded", "remote_cas": null});
    assert!(!cloud_remote_cas_used(&local_only, false, "", None));
    assert!(!cloud_remote_cas_used(
        &local_only,
        false,
        cloud,
        Some(cloud)
    ));

    let synced = json!({"status": "succeeded", "remote_cas": format!("{cloud}/")});
    assert!(cloud_remote_cas_used(&synced, false, cloud, None));
    assert!(cloud_remote_cas_used(&synced, false, "", Some(cloud)));
    assert!(!cloud_remote_cas_used(&synced, true, cloud, Some(cloud)));

    let byo = json!({"status": "succeeded", "remote_cas": "s3://team-cache/ios"});
    assert!(!cloud_remote_cas_used(&byo, false, cloud, Some(cloud)));

    assert!(note_auto_remote_cas_without_login(
        xcloom_worker::RemoteCasResolution::AutoNotLoggedIn,
        true
    ));
    assert!(!note_auto_remote_cas_without_login(
        xcloom_worker::RemoteCasResolution::Off,
        true
    ));
}

#[test]
fn remote_cas_help_lists_auto_and_what_it_does() {
    use clap::CommandFactory;
    let root = crate::Cli::command();
    for sub in ["build", "test"] {
        let cmd = root.find_subcommand(sub).expect(sub);
        let arg = cmd
            .get_arguments()
            .find(|a| a.get_long() == Some("remote-cas"))
            .unwrap_or_else(|| panic!("{sub} --remote-cas"));
        let help = arg.get_help().map(|h| h.to_string()).unwrap_or_default();
        assert!(help.contains("auto"), "{sub}: {help}");
        assert!(help.contains("xcloom login"), "{sub}: {help}");
    }
}

#[cfg(feature = "linux-cross")]
#[test]
fn linux_local_cross_options_threads_signing_profile_config_build_number_workspace_and_platform() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(repo.join("Demo.xcworkspace")).unwrap();
    fs::create_dir_all(repo.join("Demo.xcodeproj")).unwrap();

    let key = xcloom_sign::der_cms::CodeSignPrivateKey::generate_p256();
    let cert = xcloom_sign::der_cms::build_self_signed_x509_cert_with_ou_der(
        &key,
        1,
        "Apple Distribution: Demo (TEAM778899)",
        "TEAM778899",
        "US",
        -60,
        86_400,
    )
    .unwrap();
    let p12_path = td.path().join("dist.p12");
    fs::write(
        &p12_path,
        xcloom_sign::der_cms::export_pkcs12_bundle(&key, &[cert], "p12-pass!", "dist").unwrap(),
    )
    .unwrap();
    let profile_path = td.path().join("Demo.mobileprovision");
    fs::write(&profile_path, b"stub-profile").unwrap();

    let vcfg = XCLoomRepoConfig {
        workspace: "Demo.xcworkspace".into(),
        project: "Demo.xcodeproj".into(),
        scheme: "DemoApp".into(),
        platform: "ios".into(),
        minimum_deployment_target: Some("17.0".into()),
        ..Default::default()
    };

    let args = BuildArgs {
        local: true,
        p12: Some(p12_path),
        p12_password: Some("p12-pass!".into()),
        profile: Some(profile_path.clone()),
        configuration: "Staging".into(),
        build_number: "4242".into(),
        platform: "macos".into(),
        out: td
            .path()
            .join("out/Custom.ipa")
            .to_string_lossy()
            .into_owned(),
        ..Default::default()
    };

    let lopts = build_linux_local_cross_options(&repo, Some(&vcfg), &args, "archive").unwrap();
    assert_eq!(lopts.project_path, repo.join("Demo.xcworkspace"));
    assert_eq!(lopts.configuration, "Staging");
    assert_eq!(lopts.build_number_override.as_deref(), Some("4242"));
    assert_eq!(lopts.profile_path.as_deref(), Some(profile_path.as_path()));
    assert_eq!(lopts.platform, xcloom_core::config::ApplePlatform::MacOs);
    assert_eq!(lopts.team_id, "TEAM778899");
    assert_eq!(lopts.scheme_or_target.as_deref(), Some("DemoApp"));
    assert_eq!(lopts.ios_deployment_target.as_deref(), Some("17.0"));
    assert!(
        !matches!(lopts.signing_material, xcloom_sign::SigningMaterial::AdHoc),
        "p12 signing material must not be dropped to AdHoc"
    );

    // `--extension-profile` MUST fail explicitly rather than being silently dropped.
    let ext_args = BuildArgs {
        extension_profile: vec!["com.acme.demo.widget=/tmp/w.mobileprovision".into()],
        ..args
    };
    let err = build_linux_local_cross_options(&repo, Some(&vcfg), &ext_args, "archive")
        .err()
        .expect("extension_profile must be rejected explicitly on Linux local cross-build");
    assert!(
        format!("{err:#}").contains("XCLOOM-LINUX-UNSUPPORTED"),
        "unexpected error: {err:#}"
    );
}

#[tokio::test]
async fn linux_local_testflight_closed_train_auto_bump_and_export_app_id() {
    use axum::extract::Path as AxumPath;
    use axum::http::StatusCode;
    use axum::routing::{patch, post, put};
    use axum::{Json, Router};
    use std::sync::{Arc, Mutex};

    let td = tempfile::tempdir().unwrap();
    let p8_key = xcloom_sign::der_cms::CodeSignPrivateKey::generate_p256();
    let p8_path = td.path().join("AuthKey_LINUXTF1.p8");
    fs::write(&p8_path, p8_key.to_pkcs8_pem().unwrap().as_bytes()).unwrap();
    let creds = xcloom_asc::AscCredentials {
        key_id: "LINUXTF1".into(),
        issuer_id: "00000000-0000-0000-0000-000000000001".into(),
        p8_path,
    };

    let make_clean_ipa = |dir: &Path, short_ver: &str| -> (PathBuf, u64) {
        let stage = dir.join(format!("stage-{short_ver}"));
        let app = stage.join("Payload/Demo.app");
        fs::create_dir_all(&app).unwrap();
        let mut bin = vec![0u8; 0xC000];
        let mut cmds = Vec::new();
        let push_seg = |out: &mut Vec<u8>,
                        seg: &[u8],
                        sect: Option<&[u8]>,
                        vmaddr: u64,
                        fileoff: u64,
                        prot: u32,
                        sect_off: u32,
                        sect_flags: u32| {
            let base = out.len();
            let sz = if sect.is_some() { 152 } else { 72 };
            out.resize(base + sz, 0);
            out[base..base + 4].copy_from_slice(&0x19u32.to_le_bytes());
            out[base + 4..base + 8].copy_from_slice(&(sz as u32).to_le_bytes());
            out[base + 8..base + 8 + seg.len()].copy_from_slice(seg);
            out[base + 24..base + 32].copy_from_slice(&vmaddr.to_le_bytes());
            out[base + 32..base + 40].copy_from_slice(&0x4000u64.to_le_bytes());
            out[base + 40..base + 48].copy_from_slice(&fileoff.to_le_bytes());
            out[base + 48..base + 56].copy_from_slice(&0x4000u64.to_le_bytes());
            out[base + 56..base + 60].copy_from_slice(&prot.to_le_bytes());
            out[base + 60..base + 64].copy_from_slice(&prot.to_le_bytes());
            if let Some(sc) = sect {
                out[base + 64..base + 68].copy_from_slice(&1u32.to_le_bytes());
                let s = base + 72;
                out[s..s + sc.len()].copy_from_slice(sc);
                out[s + 16..s + 16 + seg.len()].copy_from_slice(seg);
                out[s + 32..s + 40]
                    .copy_from_slice(&(vmaddr + (sect_off as u64 - fileoff)).to_le_bytes());
                out[s + 40..s + 48].copy_from_slice(&16u64.to_le_bytes());
                out[s + 48..s + 52].copy_from_slice(&sect_off.to_le_bytes());
                out[s + 52..s + 56].copy_from_slice(&2u32.to_le_bytes());
                out[s + 64..s + 68].copy_from_slice(&sect_flags.to_le_bytes());
            }
        };
        push_seg(
            &mut cmds,
            b"__TEXT",
            Some(b"__text"),
            0x1_0000_0000,
            0,
            5,
            0x1000,
            0x8000_0400,
        );
        bin[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
        push_seg(
            &mut cmds,
            b"__DATA",
            Some(b"__data"),
            0x1_0000_4000,
            0x4000,
            3,
            0x4000,
            0,
        );
        push_seg(
            &mut cmds,
            b"__LINKEDIT",
            None,
            0x1_0000_8000,
            0x8000,
            1,
            0,
            0,
        );
        cmds.extend_from_slice(&0x1bu32.to_le_bytes());
        cmds.extend_from_slice(&24u32.to_le_bytes());
        cmds.extend_from_slice(&[0x42u8; 16]);
        cmds.extend_from_slice(&0x32u32.to_le_bytes());
        cmds.extend_from_slice(&24u32.to_le_bytes());
        cmds.extend_from_slice(&2u32.to_le_bytes());
        cmds.extend_from_slice(&(18u32 << 16).to_le_bytes());
        cmds.extend_from_slice(&((18u32 << 16) | (2u32 << 8)).to_le_bytes());
        cmds.extend_from_slice(&0u32.to_le_bytes());
        bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        bin[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
        bin[12..16].copy_from_slice(&2u32.to_le_bytes());
        bin[16..20].copy_from_slice(&5u32.to_le_bytes());
        bin[20..24].copy_from_slice(&(cmds.len() as u32).to_le_bytes());
        bin[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());
        bin[32..32 + cmds.len()].copy_from_slice(&cmds);
        fs::write(app.join("Demo"), &bin).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(app.join("Demo"), fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut pl = plist::Dictionary::new();
        pl.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String("com.acme.linux".into()),
        );
        pl.insert(
            "CFBundleExecutable".into(),
            plist::Value::String("Demo".into()),
        );
        pl.insert(
            "CFBundleShortVersionString".into(),
            plist::Value::String(short_ver.into()),
        );
        pl.insert("CFBundleVersion".into(), plist::Value::String("77".into()));
        plist::Value::Dictionary(pl)
            .write_xml_nosync(app.join("Info.plist"))
            .unwrap();
        let dist_key = xcloom_sign::der_cms::CodeSignPrivateKey::generate_p256();
        let dist_cert = xcloom_sign::der_cms::build_self_signed_x509_cert_with_ou_der(
            &dist_key,
            1,
            "Apple Distribution: Acme Inc (TEAM123456)",
            "TEAM123456",
            "US",
            -60,
            86_400 * 30,
        )
        .unwrap();
        let mut prof_ent = plist::Dictionary::new();
        prof_ent.insert(
            "application-identifier".into(),
            plist::Value::String("TEAM123456.com.acme.linux".into()),
        );
        prof_ent.insert(
            "com.apple.developer.team-identifier".into(),
            plist::Value::String("TEAM123456".into()),
        );
        prof_ent.insert("get-task-allow".into(), plist::Value::Boolean(false));
        let mut prof = plist::Dictionary::new();
        prof.insert(
            "UUID".into(),
            plist::Value::String("TEST-DIST-UUID-1".into()),
        );
        prof.insert("Name".into(), plist::Value::String("Acme AppStore".into()));
        prof.insert(
            "TeamIdentifier".into(),
            plist::Value::Array(vec![plist::Value::String("TEAM123456".into())]),
        );
        prof.insert(
            "ApplicationIdentifierPrefix".into(),
            plist::Value::Array(vec![plist::Value::String("TEAM123456".into())]),
        );
        prof.insert(
            "ExpirationDate".into(),
            plist::Value::Date(plist::Date::from(
                std::time::SystemTime::now() + std::time::Duration::from_secs(86_400 * 30),
            )),
        );
        prof.insert(
            "DeveloperCertificates".into(),
            plist::Value::Array(vec![plist::Value::Data(dist_cert.clone())]),
        );
        prof.insert("Entitlements".into(), plist::Value::Dictionary(prof_ent));
        let mut prof_xml = Vec::new();
        plist::Value::Dictionary(prof)
            .to_writer_xml(&mut prof_xml)
            .unwrap();
        let prof_cms = xcloom_test_support::cms_signed_data(&prof_xml);
        fs::write(app.join("embedded.mobileprovision"), &prof_cms).unwrap();

        let mut app_ent: BTreeMap<PathBuf, plist::Dictionary> = BTreeMap::new();
        let mut ent_dict = plist::Dictionary::new();
        ent_dict.insert(
            "application-identifier".to_string(),
            plist::Value::String("TEAM123456.com.acme.linux".into()),
        );
        ent_dict.insert(
            "com.apple.developer.team-identifier".to_string(),
            plist::Value::String("TEAM123456".into()),
        );
        ent_dict.insert("get-task-allow".to_string(), plist::Value::Boolean(false));
        app_ent.insert(app.clone(), ent_dict);
        let dist_mat =
            xcloom_sign::SigningMaterial::from_der_and_key(vec![dist_cert], dist_key).unwrap();
        xcloom_sign::sign_app_tree_with_settings(
            &app,
            "TEAM123456",
            &app_ent,
            &dist_mat,
            &xcloom_sign::SignSettings::default(),
        )
        .unwrap();
        let ipa = dir.join(format!("Demo-{short_ver}.ipa"));
        xcloom_pack::zip_parallel::pack_directory_to_ipa_zip(&stage, &["Payload"], &ipa).unwrap();
        let sz = fs::metadata(&ipa).unwrap().len();
        (ipa, sz)
    };

    let (ipa_v1, sz_v1) = make_clean_ipa(td.path(), "1.2.3");
    let seen_uploads: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let base_holder: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));

    let app = Router::new()
        .route(
            "/v1/buildUploads",
            post({
                let seen = seen_uploads.clone();
                move |Json(req): Json<Value>| {
                    let seen = seen.clone();
                    async move {
                        let app_id = req["data"]["relationships"]["app"]["data"]["id"]
                            .as_str()
                            .unwrap_or("")
                            .to_string();
                        let short_v = req["data"]["attributes"]["cfBundleShortVersionString"]
                            .as_str()
                            .unwrap_or("")
                            .to_string();
                        let plat = req["data"]["attributes"]["platform"]
                            .as_str()
                            .unwrap_or("")
                            .to_string();
                        seen.lock().unwrap().push((app_id, short_v.clone(), plat));
                        if short_v == "1.2.3" {
                            return (
                                StatusCode::CONFLICT,
                                Json(json!({
                                    "errors": [{
                                        "status": "409",
                                        "code": "ENTITY_ERROR.ATTRIBUTE.INVALID",
                                        "title": "Closed train",
                                        "detail": "The train version '1.2.3' is a closed train"
                                    }]
                                })),
                            );
                        }
                        (
                            StatusCode::CREATED,
                            Json(json!({ "data": { "id": "bu_linux_ok" } })),
                        )
                    }
                }
            }),
        )
        .route(
            "/v1/buildUploadFiles",
            post({
                let base_h = base_holder.clone();
                move |Json(req): Json<Value>| {
                    let base = base_h.lock().unwrap().clone();
                    async move {
                        let sz = req["data"]["attributes"]["fileSize"].as_u64().unwrap();
                        Json(json!({
                            "data": {
                                "id": "buf_linux_ok",
                                "attributes": {
                                    "uploadOperations": [{
                                        "method": "PUT",
                                        "url": format!("{base}/upload/0"),
                                        "offset": 0,
                                        "length": sz,
                                        "requestHeaders": []
                                    }]
                                }
                            }
                        }))
                    }
                }
            }),
        )
        .route("/upload/{idx}", put(|| async { "ok" }))
        .route(
            "/v1/buildUploadFiles/{id}",
            patch(|AxumPath(_id): AxumPath<String>| async {
                Json(json!({ "data": { "id": "buf_linux_ok" } }))
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    *base_holder.lock().unwrap() = base_url.clone();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let args = BuildArgs {
        local: true,
        allow_asc_writes: true,
        auto_bump_closed_train: true,
        skip_preflight: true,
        ..Default::default()
    };
    let td_rebuild = td.path().to_path_buf();
    let res = finalize_linux_local_build_and_upload_with(
        &ipa_v1,
        sz_v1,
        1,
        2,
        &args,
        "testflight",
        xcloom_core::config::ApplePlatform::MacOs,
        Some("6440009999"),
        Some(&base_url),
        Some(creds),
        |next_short| Ok(make_clean_ipa(&td_rebuild, next_short)),
    )
    .await
    .unwrap();
    srv.abort();

    assert_eq!(res["auto_bumped_short_version"], json!("1.2.4"));
    assert_eq!(res["upload"]["build_upload_id"], json!("bu_linux_ok"));
    let calls = seen_uploads.lock().unwrap().clone();
    assert_eq!(
        calls,
        vec![
            (
                "6440009999".to_string(),
                "1.2.3".to_string(),
                "MAC_OS".to_string()
            ),
            (
                "6440009999".to_string(),
                "1.2.4".to_string(),
                "MAC_OS".to_string()
            ),
        ]
    );
}

#[test]
fn remote_build_extra_fields_and_mode_flag_compatibility() {
    let args = BuildArgs {
        skip_preflight: true,
        xcode_archive: true,
        xcode_export: true,
        allow_asc_writes: true,
        build_number: "20261129".into(),
        configuration: "Staging".into(),
        auto_bump_closed_train: true,
        locked_packages: true,
        ..Default::default()
    };
    let mut extra = json!({});
    apply_remote_build_extra_fields(&mut extra, &args);
    assert_eq!(extra["skip_preflight"], json!(true));
    assert_eq!(extra["xcode_archive"], json!(true));
    assert_eq!(extra["xcode_export"], json!(true));
    assert_eq!(extra["allow_asc_writes"], json!(true));
    assert_eq!(extra["build_number"], json!("20261129"));
    assert_eq!(extra["configuration"], json!("Staging"));
    assert_eq!(extra["auto_bump_closed_train"], json!(true));
    assert_eq!(extra["locked_packages"], json!(true));

    // `--workspace-root` rejected on remote execution, allowed on local.
    let ws_args = BuildArgs {
        workspace_root: Some(PathBuf::from("/tmp/monorepo")),
        ..Default::default()
    };
    assert!(validate_build_mode_flag_compatibility(&ws_args, true).is_ok());
    let err_ws = validate_build_mode_flag_compatibility(&ws_args, false).unwrap_err();
    assert!(
        format!("{err_ws:#}").contains("--workspace-root"),
        "{err_ws:#}"
    );

    // `--download-app` rejected on local execution, allowed on remote.
    let dl_args = BuildArgs {
        download_app: Some(PathBuf::from("/tmp/App.app")),
        ..Default::default()
    };
    assert!(validate_build_mode_flag_compatibility(&dl_args, false).is_ok());
    let err_dl = validate_build_mode_flag_compatibility(&dl_args, true).unwrap_err();
    assert!(
        format!("{err_dl:#}").contains("--download-app"),
        "{err_dl:#}"
    );
}

#[tokio::test]
async fn local_dry_run_rebases_native_ios_subdir() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("wrapper-app");
    fs::create_dir_all(repo.join("ios/MobileApp.xcodeproj")).unwrap();
    fs::write(
        repo.join("ios/.xcloom.json"),
        r#"{"project":"MobileApp.xcodeproj","scheme":"MobileApp"}"#,
    )
    .unwrap();
    fs::write(
        repo.join("ios/MobileApp.xcodeproj/project.pbxproj"),
        "SDKROOT = iphoneos;\n",
    )
    .unwrap();

    let args = BuildArgs {
        repo: repo.to_string_lossy().into_owned(),
        local: true,
        dry_run: true,
        ..Default::default()
    };
    let plan = run_build_flow_inner(&args, "build").await.unwrap();
    assert_eq!(plan["project"], json!("MobileApp.xcodeproj"));
    assert_eq!(plan["scheme"], json!("MobileApp"));
}

#[test]
fn cas_serve_store_options_preserves_trimmed_kv_namespace() {
    assert_eq!(
        crate::cluster_cli::build_cas_serve_store_options(None).kv_namespace,
        ""
    );
    assert_eq!(
        crate::cluster_cli::build_cas_serve_store_options(Some("  untrusted/pr-42  ")).kv_namespace,
        "untrusted/pr-42"
    );
}

#[tokio::test]
async fn sse_reconnect_after_healthy_poll_does_not_wait_for_backoff() {
    use axum::response::sse::{Event, Sse};
    use axum::routing::get;
    use axum::{Json, Router};
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let attempts = Arc::new(AtomicUsize::new(0));
    let at = attempts.clone();
    let router = Router::new()
        .route(
            "/v1/builds/b_fast/stream",
            get(move || {
                let at = at.clone();
                async move {
                    let n = at.fetch_add(1, Ordering::SeqCst);
                    let mut events: Vec<Result<Event, Infallible>> = vec![Ok(Event::default()
                        .id(format!("{n}"))
                        .event("log")
                        .data(json!({ "line": format!("chunk {n}") }).to_string()))];
                    if n >= 1 {
                        events.push(Ok(Event::default().event("done").data(
                            json!({ "build_id": "b_fast", "status": "succeeded" }).to_string(),
                        )));
                    }
                    Sse::new(futures_util::stream::iter(events))
                }
            }),
        )
        .route(
            "/v1/builds/b_fast",
            get(|| async { Json(json!({ "build_id": "b_fast", "status": "running" })) }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    // Hang guard: with a one-hour backoff this only returns if the reconnect does not sleep.
    let done = tokio::time::timeout(
        Duration::from_secs(60),
        stream_build_with_policy(
            &xcloom_core::http_client::loopback_client(),
            &base,
            "tok",
            "b_fast",
            true,
            Duration::from_secs(3600),
            Duration::from_secs(3600),
            3,
            Some(5),
            &mut crate::client_phases::QueueObserver::default(),
        ),
    )
    .await
    .expect("reconnect after a healthy poll must not sleep for the backoff")
    .unwrap();
    assert_eq!(done["status"], json!("succeeded"));
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    srv.abort();
}

#[test]
fn sse_reconnect_backs_off_after_streams_that_close_at_once() {
    let short = Duration::from_millis(20);
    let long = Duration::from_millis(250);
    assert!(
        sse_reconnect_skips_backoff(0, short),
        "first reconnect is immediate"
    );
    assert!(
        sse_reconnect_skips_backoff(3, long),
        "a stream that stayed open earns another"
    );
    assert!(
        !sse_reconnect_skips_backoff(1, short),
        "repeated instant drops back off"
    );
    assert!(!sse_reconnect_skips_backoff(7, Duration::ZERO));
}

/// A committed Xcode app repo with one uncommitted edit.
fn dirty_app_repo() -> (tempfile::TempDir, PathBuf) {
    fn snapshot_tree(base: &Path, cur: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
        for ent in fs::read_dir(cur).unwrap().flatten() {
            let p = ent.path();
            let meta = fs::symlink_metadata(&p).unwrap();
            if meta.is_dir() {
                snapshot_tree(base, &p, out);
            } else if meta.is_file() {
                let rel = p.strip_prefix(base).unwrap().to_path_buf();
                out.push((rel, fs::read(&p).unwrap()));
            }
        }
    }
    static TEMPLATE: std::sync::OnceLock<Vec<(PathBuf, Vec<u8>)>> = std::sync::OnceLock::new();
    let entries = TEMPLATE.get_or_init(|| {
        let (_td, repo, _head) = crate::scanner::tests::committed_repo(&[
            ("Demo.xcodeproj/project.pbxproj", "SDKROOT = iphoneos;\n"),
            (
                ".xcloom.json",
                r#"{"project":"Demo.xcodeproj","scheme":"Demo"}"#,
            ),
            ("Sources/App.swift", "struct App {}\n"),
        ]);
        fs::write(
            repo.join("Sources/App.swift"),
            "struct App { var wip = 1 }\n",
        )
        .unwrap();
        let mut files = Vec::new();
        snapshot_tree(&repo, &repo, &mut files);
        files
    });
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(repo.join(".git/objects/info")).unwrap();
    fs::create_dir_all(repo.join(".git/objects/pack")).unwrap();
    fs::create_dir_all(repo.join(".git/refs/tags")).unwrap();
    for (rel, bytes) in entries {
        let dst = repo.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&dst, bytes).unwrap();
    }
    (td, repo)
}

fn dry_run_args(repo: &Path, local: bool, dirty: bool) -> BuildArgs {
    BuildArgs {
        repo: repo.to_string_lossy().into_owned(),
        local,
        remote: !local,
        url: if local {
            String::new()
        } else {
            "http://127.0.0.1:9".into()
        },
        token: if local { String::new() } else { "t".into() },
        dirty,
        dry_run: true,
        ..Default::default()
    }
}

#[tokio::test]
async fn archive_and_testflight_refuse_a_dirty_tree_locally_and_remotely_unless_dirty() {
    let (_td, repo) = dirty_app_repo();
    for mode in ["archive", "testflight"] {
        for local in [true, false] {
            let err = run_build_flow_inner(&dry_run_args(&repo, local, false), mode)
                .await
                .expect_err("a dirty tree must not ship without --dirty");
            assert_eq!(
                crate::output::error_code(&err),
                "dirty_working_tree",
                "{mode} local={local}: {err:#}"
            );
            assert!(format!("{err:#}").contains("modified: Sources/App.swift"));

            let plan = run_build_flow_inner(&dry_run_args(&repo, local, true), mode)
                .await
                .unwrap_or_else(|e| panic!("{mode} local={local} --dirty: {e:#}"));
            assert_eq!(plan["status"], json!("dry_run"));
            let expected_execution = if local {
                if cfg!(target_os = "macos") {
                    "local"
                } else {
                    "local-linux-cross"
                }
            } else {
                "remote"
            };
            assert_eq!(plan["execution"], json!(expected_execution));
        }
    }
}

#[tokio::test]
async fn local_development_builds_and_gitless_releases_are_not_checked() {
    let (_td, repo) = dirty_app_repo();
    let plan = run_build_flow_inner(&dry_run_args(&repo, true, false), "build")
        .await
        .expect("local `build` of a dirty tree is a development build");
    assert_eq!(plan["status"], json!("dry_run"));

    let gitless = tempfile::tempdir().unwrap();
    fs::create_dir_all(gitless.path().join("Demo.xcodeproj")).unwrap();
    fs::write(
        gitless.path().join("Demo.xcodeproj/project.pbxproj"),
        "SDKROOT = iphoneos;\n",
    )
    .unwrap();
    for local in [true, false] {
        let plan = run_build_flow_inner(&dry_run_args(gitless.path(), local, false), "testflight")
            .await
            .unwrap_or_else(|e| panic!("gitless local={local}: {e:#}"));
        assert_eq!(plan["status"], json!("dry_run"));
    }
}

#[test]
fn dirty_tree_policy_allows_remote_builds_and_keeps_releases_strict() {
    use DirtyTreePolicy::{Allow, AllowWithNote};
    use RefuseCause::{Default as Strict, RemoteDirtyConfig as Cfg, RequireCleanFlag as Flag};
    let refuse = DirtyTreePolicy::Refuse;
    // (mode, local, --dirty, --require-clean, .xcloom.json remote_dirty) -> policy
    let cases = [
        ("build", false, false, false, None, AllowWithNote),
        ("build", false, false, false, Some(true), AllowWithNote),
        ("build", false, false, false, Some(false), refuse(Cfg)),
        ("build", false, true, false, Some(false), Allow),
        ("build", false, true, false, None, Allow),
        ("build", false, false, true, None, refuse(Flag)),
        ("build", false, false, true, Some(true), refuse(Flag)),
        ("archive", false, false, false, None, refuse(Strict)),
        ("archive", false, false, false, Some(true), refuse(Strict)),
        ("archive", false, true, false, None, Allow),
        ("archive", true, false, false, None, refuse(Strict)),
        ("archive", true, true, false, None, Allow),
        ("testflight", false, false, false, None, refuse(Strict)),
        ("testflight", false, true, false, None, Allow),
        ("testflight", true, false, false, Some(true), refuse(Strict)),
        ("testflight", true, true, false, None, Allow),
    ];
    for (mode, local, dirty, require_clean, cfg, want) in cases {
        assert_eq!(
            dirty_tree_policy(mode, local, dirty, require_clean, cfg),
            want,
            "{mode} local={local} dirty={dirty} require_clean={require_clean} cfg={cfg:?}"
        );
    }
}

#[tokio::test]
async fn remote_build_reads_a_dirty_tree_by_default_and_records_it_as_dirty() {
    let (_td, repo) = dirty_app_repo();
    let plan = run_build_flow_inner(&dry_run_args(&repo, false, false), "build")
        .await
        .expect("a remote development build reads uncommitted changes by default");
    assert_eq!(plan["status"], json!("dry_run"));
    assert_eq!(plan["execution"], json!("remote"));

    // `--scan-only` lists what that build uploads and records it under the dirty marker.
    let mut scan_args = dry_run_args(&repo, false, false);
    scan_args.dry_run = false;
    scan_args.scan_only = true;
    let scan = run_build_flow_inner(&scan_args, "build").await.unwrap();
    let head = crate::scanner::tests::git(&repo, &["rev-parse", "HEAD"]);
    let recorded = scan["ref"].as_str().unwrap();
    assert!(
        recorded.starts_with(&format!("{}-dirty-", &head[..9])),
        "{recorded}"
    );

    let mut strict = dry_run_args(&repo, false, false);
    strict.require_clean = true;
    let err = run_build_flow_inner(&strict, "build").await.unwrap_err();
    assert_eq!(crate::output::error_code(&err), "dirty_working_tree");
    // clap refuses `--dirty` with `--require-clean`, so the error never suggests it.
    let msg = err.to_string();
    assert!(msg.contains("drop --require-clean"), "{msg}");
    assert!(!msg.contains("--dirty"), "{msg}");
    strict.dry_run = false;
    strict.scan_only = true;
    let err = run_build_flow_inner(&strict, "build").await.unwrap_err();
    assert_eq!(crate::output::error_code(&err), "dirty_working_tree");

    let mut both = dry_run_args(&repo, false, true);
    both.require_clean = true;
    let err = run_build_flow_inner(&both, "build").await.unwrap_err();
    assert_eq!(crate::output::error_code(&err), "usage_error");

    fs::write(
        repo.join(".xcloom.json"),
        r#"{"project":"Demo.xcodeproj","scheme":"Demo","remote_dirty":false}"#,
    )
    .unwrap();
    let err = run_build_flow_inner(&dry_run_args(&repo, false, false), "build")
        .await
        .unwrap_err();
    assert_eq!(crate::output::error_code(&err), "dirty_working_tree");
    let msg = err.to_string();
    assert!(msg.contains("\"remote_dirty\": true"), "{msg}");
    assert!(!msg.contains(crate::scanner::DIRTY_TREE_HINT), "{msg}");
    // `archive` keeps the default hint: `--dirty` is the way to ship a dirty tree there.
    let err = run_build_flow_inner(&dry_run_args(&repo, false, false), "archive")
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains(crate::scanner::DIRTY_TREE_HINT),
        "{err}"
    );
    run_build_flow_inner(&dry_run_args(&repo, false, true), "build")
        .await
        .expect("--dirty overrides `remote_dirty: false`");
}

#[tokio::test]
async fn react_native_release_checks_the_named_repo_not_only_its_ios_folder() {
    let (_td, repo, _head) = crate::scanner::tests::committed_repo(&[
        ("package.json", "{}\n"),
        ("App.tsx", "export default 1\n"),
        (
            "ios/MobileApp.xcodeproj/project.pbxproj",
            "SDKROOT = iphoneos;\n",
        ),
        (
            "ios/.xcloom.json",
            r#"{"project":"MobileApp.xcodeproj","scheme":"MobileApp"}"#,
        ),
    ]);
    fs::write(repo.join("App.tsx"), "export default 2\n").unwrap();
    let err = run_build_flow_inner(&dry_run_args(&repo, true, false), "archive")
        .await
        .unwrap_err();
    assert_eq!(crate::output::error_code(&err), "dirty_working_tree");
    assert!(format!("{err:#}").contains("modified: App.tsx"));
}

#[tokio::test]
async fn scan_only_and_remote_dry_run_refuse_a_ref_that_is_not_head() {
    let (_td, repo, first) = crate::scanner::tests::committed_repo(&[("App.swift", "1\n")]);
    fs::write(repo.join("App.swift"), "2\n").unwrap();
    crate::scanner::tests::git(&repo, &["commit", "-q", "-am", "two"]);
    let mut args = dry_run_args(&repo, false, false);
    args.git_ref = first.clone();
    let err = run_build_flow_inner(&args, "testflight").await.unwrap_err();
    assert_eq!(crate::output::error_code(&err), "ref_not_checked_out");

    args.dry_run = false;
    args.scan_only = true;
    let err = run_build_flow_inner(&args, "build").await.unwrap_err();
    assert_eq!(crate::output::error_code(&err), "ref_not_checked_out");
    args.git_ref = "HEAD".into();
    let scan = run_build_flow_inner(&args, "build").await.unwrap();
    let head = crate::scanner::tests::git(&repo, &["rev-parse", "HEAD"]);
    assert_eq!(scan["ref"], json!(head[..12]));
}

#[tokio::test]
async fn local_development_build_still_refuses_a_ref_other_than_head() {
    let (_td, repo, first) = crate::scanner::tests::committed_repo(&[
        ("Demo.xcodeproj/project.pbxproj", "SDKROOT = iphoneos;\n"),
        ("App.swift", "1\n"),
    ]);
    fs::write(repo.join("App.swift"), "2\n").unwrap();
    crate::scanner::tests::git(&repo, &["commit", "-q", "-am", "two"]);
    let mut args = dry_run_args(&repo, true, false);
    args.git_ref = first;
    let err = run_build_flow_inner(&args, "build").await.unwrap_err();
    assert_eq!(crate::output::error_code(&err), "ref_not_checked_out");
    args.git_ref = "main".into();
    run_build_flow_inner(&args, "build").await.unwrap();
}

#[tokio::test]
async fn release_checks_an_ios_folder_that_is_its_own_repository() {
    // A gitless wrapper folder whose native app in `ios/` is a git repository of its own.
    let wrapper = tempfile::tempdir().unwrap();
    let ios = wrapper.path().join("ios");
    fs::create_dir_all(ios.join("MobileApp.xcodeproj")).unwrap();
    fs::write(
        ios.join("MobileApp.xcodeproj/project.pbxproj"),
        "SDKROOT = iphoneos;\n",
    )
    .unwrap();
    fs::write(
        ios.join(".xcloom.json"),
        r#"{"project":"MobileApp.xcodeproj","scheme":"MobileApp"}"#,
    )
    .unwrap();
    fs::write(ios.join("App.swift"), "struct App {}\n").unwrap();
    for step in [
        &["init", "-q"][..],
        &["add", "-A"],
        &["commit", "-q", "-m", "init"],
    ] {
        crate::scanner::tests::git(&ios, step);
    }
    fs::write(ios.join("App.swift"), "struct App { var wip = 1 }\n").unwrap();
    let args = dry_run_args(wrapper.path(), true, false);
    let err = run_build_flow_inner(&args, "archive").await.unwrap_err();
    assert_eq!(crate::output::error_code(&err), "dirty_working_tree");
    let plan = run_build_flow_inner(&dry_run_args(wrapper.path(), true, true), "archive")
        .await
        .unwrap();
    assert_eq!(plan["project"], json!("MobileApp.xcodeproj"));
}

#[test]
fn text_summary_is_the_local_one_only_for_local_builds() {
    let local = json!({
        "build_id": "local_direct",
        "execution": "local",
        "status": "succeeded",
        "engine": "direct",
        "mode": "build",
        "scheme": "App",
        "configuration": "Debug",
        "platform": "ios-simulator",
        "total_seconds": 0.05,
        "cache_hits": 5,
        "cache_misses": 0,
        "app_path": "/x/App.app",
    });
    let args = BuildArgs {
        repo: ".".into(),
        ..BuildArgs::default()
    };
    let out = format_build_summary_human(&args, "build", &local);
    assert!(
        out.contains("Built App (Debug) in 0.1s · direct · 5 of 5 compile steps from cache"),
        "{out}"
    );
    assert!(out.ends_with("\n  next  xcloom run"), "{out}");
    assert!(!out.contains("local_direct"), "{out}");

    let elsewhere = BuildArgs {
        repo: "apps/My App".into(),
        ..BuildArgs::default()
    };
    let out = format_build_summary_human(&elsewhere, "build", &local);
    assert!(
        out.ends_with("next  xcloom run --repo 'apps/My App'"),
        "{out}"
    );

    // Archives and remote builds keep the shared summary with their build id.
    assert!(format_build_summary_human(&args, "archive", &local).starts_with("[OK] local_direct"));
    let mut remote = local.clone();
    remote["build_id"] = json!("vx_123");
    remote.as_object_mut().unwrap().remove("execution");
    assert!(format_build_summary_human(&args, "build", &remote).starts_with("[OK] vx_123"));
}
