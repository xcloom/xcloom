use super::*;

#[test]
fn validate_remote_path_id_accepts_safe_ids_and_rejects_traversal() {
    for good in [
        "vx_20261121120000_a1b2c3d4",
        "prod-slot-1",
        "mac-studio.local_01",
        "a",
    ] {
        assert_eq!(validate_remote_path_id("build_id", good).unwrap(), good);
    }

    for bad in [
        "",
        ".",
        "..",
        "../admin/tokens",
        "..%2fadmin%2ftokens",
        "foo..bar",
        "a/b",
        "a\\b",
        "id?admin=1",
        "id#frag",
        "id%20space",
        "id with space",
        " id",
        "id\n",
    ] {
        let err = validate_remote_path_id("build_id", bad).unwrap_err();
        assert!(
            err.to_string().contains("invalid build_id"),
            "expected rejection for '{bad}', got: {err}"
        );
    }
}

#[tokio::test]
async fn status_cmd_rejects_path_traversal_and_propagates_http_errors_and_formats_human() {
    use axum::http::StatusCode;
    use axum::routing::get;
    use axum::{Json, Router};

    let err_status = run_status_cmd(
        "../admin/tokens".into(),
        false,
        false,
        String::new(),
        false,
        None,
        String::new(),
        "http://127.0.0.1:1".into(),
        "tok".into(),
        String::new(),
        Output::new(true),
    )
    .await
    .unwrap_err();
    assert!(
        err_status.to_string().contains("invalid build_id"),
        "{err_status}"
    );

    let err_watch_no_id = run_status_cmd(
        String::new(),
        true,
        false,
        String::new(),
        false,
        None,
        String::new(),
        "http://127.0.0.1:1".into(),
        "tok".into(),
        String::new(),
        Output::new(true),
    )
    .await
    .unwrap_err();
    assert!(
        err_watch_no_id
            .to_string()
            .contains("--watch requires a build id"),
        "{err_watch_no_id}"
    );

    let router = Router::new()
        .route(
            "/v1/builds/b_401",
            get(|| async {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({ "detail": "invalid bearer token" })),
                )
            }),
        )
        .route(
            "/v1/builds/b_404",
            get(|| async {
                (
                    StatusCode::NOT_FOUND,
                    Json(json!({ "detail": "build not found" })),
                )
            }),
        )
        .route(
            "/v1/builds/b_ok",
            get(|| async {
                Json(json!({
                    "build_id": "b_ok",
                    "repo_id": "acme-ios",
                    "scheme": "AcmeApp",
                    "mode": "build",
                    "worker_id": "mac-studio-1",
                    "status": "succeeded",
                    "total_seconds": 4.5,
                    "mac_seconds": 2.1,
                    "cache_hits": 18,
                    "cache_misses": 2,
                    "pr_url": "https://github.com/acme/ios/pull/42",
                    "check_run_url": "https://github.com/acme/ios/runs/999"
                }))
            }),
        )
        .route(
            "/health",
            get(|| async {
                Json(json!({
                    "ok": true,
                    "workers_online": 3,
                    "queued": 1,
                    "running": 2,
                    "version": "1.2.3"
                }))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let err_401 = run_status_cmd(
        "b_401".into(),
        false,
        false,
        String::new(),
        false,
        None,
        String::new(),
        base.clone(),
        "bad_tok".into(),
        String::new(),
        Output::new(true),
    )
    .await
    .unwrap_err();
    assert!(
        err_401.to_string().contains("401") && err_401.to_string().contains("invalid bearer token"),
        "{err_401}"
    );

    let err_404 = run_status_cmd(
        "b_404".into(),
        false,
        false,
        String::new(),
        false,
        None,
        String::new(),
        base.clone(),
        "tok".into(),
        String::new(),
        Output::new(false),
    )
    .await
    .unwrap_err();
    assert!(
        err_404.to_string().contains("404") && err_404.to_string().contains("build not found"),
        "{err_404}"
    );

    run_status_cmd(
        "b_ok".into(),
        false,
        false,
        String::new(),
        false,
        None,
        String::new(),
        base.clone(),
        "tok".into(),
        String::new(),
        Output::new(true),
    )
    .await
    .unwrap();

    run_status_cmd(
        String::new(),
        false,
        false,
        String::new(),
        false,
        None,
        String::new(),
        base,
        "tok".into(),
        String::new(),
        Output::new(false),
    )
    .await
    .unwrap();

    let health_human = format_status_human(
        "",
        &json!({ "ok": true, "workers_online": 3, "queued": 1, "running": 2, "version": "1.2.3" }),
    );
    assert!(health_human.contains("workers_online=3"));
    assert!(health_human.contains("queued=1"));
    assert!(health_human.contains("running=2"));
    // A current server sends no worker count on public `/health`: none is printed.
    let aggregate = format_status_human(
        "",
        &json!({ "ok": true, "queued": 4, "running": 1, "engine": "xcloom-rust-v3" }),
    );
    assert!(!aggregate.contains("workers_online"), "{aggregate}");
    assert!(aggregate.contains("queued=4") && aggregate.contains("running=1"));

    let build_human = format_status_human(
        "b_fail",
        &json!({
            "build_id": "b_fail",
            "repo_id": "demo-ios",
            "scheme": "DemoApp",
            "status": "failed",
            "mode": "build",
            "worker_id": "mac-1",
            "total_seconds": 3.4,
            "mac_seconds": 2.1,
            "cache_hits": 16,
            "cache_misses": 4,
            "pr_url": "https://github.com/acme/demo/pull/42",
            "check_run_url": "https://github.com/acme/demo/runs/777",
            "error": "swiftc exited 1",
            "diagnostics": [
                { "severity": "error", "file": "App/Main.swift", "line": 42, "message": "cannot find 'foo' in scope" }
            ],
            "phases": [
                { "key": "source_sync", "label": "Source sync", "seconds": 0.4, "status": "done" },
                { "key": "compile", "label": "Compile & link", "seconds": 2.1, "status": "failed", "metered": true }
            ]
        }),
    );
    assert!(
        build_human.contains("Build b_fail (FAILED)"),
        "{build_human}"
    );
    assert!(build_human.contains("repo: demo-ios"), "{build_human}");
    assert!(build_human.contains("scheme: DemoApp"), "{build_human}");
    assert!(
        build_human.contains("mac: 2.10s (metered)"),
        "{build_human}"
    );
    assert!(
        build_human.contains("Compile & link 2.10s (metered) [failed]"),
        "{build_human}"
    );
    assert!(
        build_human.contains("cache: 16/20 (80.0% hit)"),
        "{build_human}"
    );
    assert!(
        build_human.contains("PR: https://github.com/acme/demo/pull/42"),
        "{build_human}"
    );
    assert!(
        build_human.contains("Check Run: https://github.com/acme/demo/runs/777"),
        "{build_human}"
    );
    assert!(
        build_human.contains("error: swiftc exited 1"),
        "{build_human}"
    );
    assert!(
        build_human.contains("[error] App/Main.swift:42: cannot find 'foo' in scope"),
        "{build_human}"
    );

    let queued_human = format_status_human(
        "b_q",
        &json!({
            "build_id": "b_q",
            "status": "queued",
            "mode": "build",
            "queue_info": {
                "position": 2,
                "total_queued": 5,
                "reason_detail": "Waiting for worker",
                "estimated_wait_seconds": 14.0
            }
        }),
    );
    assert!(
        queued_human.contains("Build b_q (QUEUED)"),
        "{queued_human}"
    );
    assert!(
        queued_human.contains("queue: #2/5 - Waiting for worker (ETA ~14s)"),
        "{queued_human}"
    );

    let running_human = format_status_human(
        "b_run",
        &json!({
            "build_id": "b_run",
            "status": "running",
            "current_phase": "compile",
            "phases": [
                { "key": "compile", "label": "Compile & link", "seconds": 1.5, "status": "running", "metered": true }
            ]
        }),
    );
    assert!(
        running_human.contains("active phase: Compile & link"),
        "{running_human}"
    );

    let mut raw_build_json = json!({
        "build_id": "b_ok",
        "status": "succeeded",
        "pr_url": "https://github.com/acme/ios/pull/42",
        "check_run_url": "https://github.com/acme/ios/runs/999"
    });
    normalize_status_build_json(&mut raw_build_json);
    assert_eq!(raw_build_json["ok"], json!(true));
    assert_eq!(
        raw_build_json["pr_url"],
        json!("https://github.com/acme/ios/pull/42")
    );
    assert_eq!(
        raw_build_json["check_run_url"],
        json!("https://github.com/acme/ios/runs/999")
    );

    use clap::Parser;
    assert!(crate::Cli::try_parse_from(["xcloom", "status", "b_1", "--watch"]).is_ok());
    assert!(crate::Cli::try_parse_from([
        "xcloom",
        "status",
        "b_1",
        "--watch",
        "--context",
        "staging"
    ])
    .is_ok());
    assert!(
        crate::Cli::try_parse_from(["xcloom", "status", "b_1", "--watch", "--cancel"]).is_err()
    );
    assert!(crate::Cli::try_parse_from(["xcloom", "status", "b_1", "--watch", "--retry"]).is_err());

    srv.abort();
}

#[tokio::test]
async fn status_watch_streams_sse_resumes_with_last_event_id_and_sets_exit_status() {
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::sse::{Event, Sse};
    use axum::routing::get;
    use axum::{Json, Router};
    use std::convert::Infallible;
    use std::sync::{Arc, Mutex};

    let seen_ids: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_ids_route = seen_ids.clone();
    let router = Router::new()
        .route(
            "/v1/builds/b_watch_ok/stream",
            get(move |headers: HeaderMap| {
                let seen_ids = seen_ids_route.clone();
                async move {
                    let last_id = headers
                        .get("last-event-id")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    let n = {
                        let mut g = seen_ids.lock().unwrap();
                        g.push(last_id.clone());
                        g.len()
                    };
                    if n == 1 {
                        let events: Vec<Result<Event, Infallible>> = vec![
                            Ok(Event::default().id("10").event("status").data(
                                json!({ "status": "running", "current_phase": "compile" })
                                    .to_string(),
                            )),
                            Ok(Event::default()
                                .id("28")
                                .event("log")
                                .data(json!({ "line": "compiling App.swift" }).to_string())),
                        ];
                        Sse::new(futures_util::stream::iter(events))
                    } else {
                        let events: Vec<Result<Event, Infallible>> = vec![
                            Ok(Event::default()
                                .id("64")
                                .event("log")
                                .data(json!({ "line": "linking App" }).to_string())),
                            Ok(Event::default().id("64").event("done").data(
                                json!({
                                    "build_id": "b_watch_ok",
                                    "status": "succeeded",
                                    "total_seconds": 3.1,
                                    "mac_seconds": 1.8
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
            "/v1/builds/b_watch_ok",
            get(|| async { Json(json!({ "build_id": "b_watch_ok", "status": "running" })) }),
        )
        .route(
            "/v1/builds/b_watch_fail/stream",
            get(|| async {
                let events: Vec<Result<Event, Infallible>> =
                    vec![Ok(Event::default().id("99").event("done").data(
                        json!({
                            "build_id": "b_watch_fail",
                            "status": "failed",
                            "error": "linker exited 1"
                        })
                        .to_string(),
                    ))];
                Sse::new(futures_util::stream::iter(events))
            }),
        )
        .route(
            "/v1/builds/b_watch_cancel/stream",
            get(|| async {
                let events: Vec<Result<Event, Infallible>> =
                    vec![Ok(Event::default().id("101").event("done").data(
                        json!({
                            "build_id": "b_watch_cancel",
                            "status": "canceled",
                            "error": "canceled by user"
                        })
                        .to_string(),
                    ))];
                Sse::new(futures_util::stream::iter(events))
            }),
        )
        .route(
            "/v1/builds/b_watch_eof/stream",
            get(|| async {
                let events: Vec<Result<Event, Infallible>> = vec![Ok(Event::default()
                    .id("5")
                    .event("log")
                    .data(json!({ "line": "partial log" }).to_string()))];
                Sse::new(futures_util::stream::iter(events))
            }),
        )
        .route(
            "/v1/builds/b_watch_eof",
            get(|| async { (StatusCode::NOT_FOUND, Json(json!({ "detail": "gone" }))) }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    // 1. Succeeded after mid-stream drop + Last-Event-ID reconnect returns Ok(()).
    run_status_cmd_with_policy(
        "b_watch_ok".into(),
        true,
        false,
        String::new(),
        false,
        None,
        String::new(),
        base.clone(),
        "mock_tok_1".into(),
        String::new(),
        Output::new(true),
        Duration::from_millis(10),
        Duration::from_millis(20),
        3,
        Some(5),
    )
    .await
    .expect("status --watch must return Ok on succeeded build after SSE resume");
    assert_eq!(
        *seen_ids.lock().unwrap(),
        vec![None, Some("28".to_string())],
        "reconnect must send Last-Event-ID: 28"
    );

    // 2. Failed build returns Err(...) for non-zero exit.
    let fail_err = run_status_cmd_with_policy(
        "b_watch_fail".into(),
        true,
        false,
        String::new(),
        false,
        None,
        String::new(),
        base.clone(),
        "mock_tok_1".into(),
        String::new(),
        Output::new(true),
        Duration::from_millis(10),
        Duration::from_millis(20),
        3,
        Some(5),
    )
    .await
    .expect_err("status --watch must fail non-zero on failed build");
    assert!(
        fail_err.to_string().contains("failed") && fail_err.to_string().contains("linker exited 1"),
        "{fail_err}"
    );

    // 2b. Canceled build also returns Err(...) for non-zero exit.
    let cancel_err = run_status_cmd_with_policy(
        "b_watch_cancel".into(),
        true,
        false,
        String::new(),
        false,
        None,
        String::new(),
        base.clone(),
        "mock_tok_1".into(),
        String::new(),
        Output::new(true),
        Duration::from_millis(10),
        Duration::from_millis(20),
        3,
        Some(5),
    )
    .await
    .expect_err("status --watch must fail non-zero on canceled build");
    assert!(cancel_err.to_string().contains("canceled"), "{cancel_err}");

    // 3. Stream ending without `done` (and no terminal build available) returns Err(...).
    let eof_err = run_status_cmd_with_policy(
        "b_watch_eof".into(),
        true,
        false,
        String::new(),
        false,
        None,
        String::new(),
        base,
        "mock_tok_1".into(),
        String::new(),
        Output::new(true),
        Duration::from_millis(10),
        Duration::from_millis(20),
        2,
        Some(2),
    )
    .await
    .expect_err("status --watch must fail when stream ends without done");
    assert!(eof_err.to_string().contains("404"), "{eof_err}");

    srv.abort();
}

#[test]
fn login_config_update_resets_stale_ssh_url_admin_token_and_slots() {
    // 1. --url without --ssh clears stale ssh_host, admin_token, and slots.
    let mut cfg = ClientConfig {
        url: "http://127.0.0.1:1924".into(),
        ssh_host: "mac-studio".into(),
        token: "old_tok".into(),
        admin_token: "old_adm".into(),
        slots: BTreeMap::from([("old_slot".into(), "old_slot_tok".into())]),
        ..Default::default()
    };
    apply_login_config_update(
        &mut cfg,
        "https://cloud.example.com/",
        "",
        "",
        "new_tok",
        "",
    );
    assert_eq!(cfg.url, "https://cloud.example.com");
    assert!(cfg.ssh_host.is_empty(), "ssh_host must be cleared");
    assert_eq!(cfg.token, "new_tok");
    assert!(
        cfg.admin_token.is_empty(),
        "stale admin_token must be cleared"
    );
    assert!(cfg.slots.is_empty(), "stale slots must be cleared");

    // 2. --ssh without --url resets URL to http://127.0.0.1:1924 even if HTTPS URL was saved,
    //    and keeps ONLY the newly supplied --slot.
    cfg.admin_token = "cloud_adm".into();
    cfg.slots.insert("cloud_slot".into(), "cloud_s_tok".into());
    apply_login_config_update(&mut cfg, "", "build-mac", "local_slot", "local_s_tok", "");
    assert_eq!(cfg.url, "http://127.0.0.1:1924");
    assert_eq!(cfg.ssh_host, "build-mac");
    assert!(cfg.admin_token.is_empty());
    assert!(cfg.token.is_empty());
    assert_eq!(
        cfg.slots,
        BTreeMap::from([("local_slot".into(), "local_s_tok".into())])
    );

    // 3. Re-authenticating against the SAME endpoint preserves other slots and admin_token.
    apply_login_config_update(&mut cfg, "", "build-mac", "", "", "new_adm");
    apply_login_config_update(&mut cfg, "", "build-mac", "second_slot", "second_tok", "");
    assert_eq!(cfg.admin_token, "new_adm");
    assert_eq!(cfg.slots.len(), 2);
    assert_eq!(cfg.slots["local_slot"], "local_s_tok");
    assert_eq!(cfg.slots["second_slot"], "second_tok");
}

#[test]
fn token_login_without_url_uses_cloud_url_chain_and_writes_both_configs() {
    let mut env = xcloom_test_support::EnvGuard::cleared(&[
        "XCLOOM_CONFIG",
        "VELOX_CONFIG",
        "XCLOOM_CLOUD_CONFIG",
        "XCLOOM_CLOUD_URL",
        "XCLOOM_URL",
    ]);
    let td = tempfile::tempdir().unwrap();
    let cfg_path = td.path().join("config.json");
    let cloud_path = td.path().join("cloud.json");
    env.set("XCLOOM_CONFIG", &cfg_path)
        .set("XCLOOM_CLOUD_CONFIG", &cloud_path);

    let read = |p: &Path| -> Value { serde_json::from_slice(&fs::read(p).unwrap()).unwrap() };
    let login = |tok: &str| {
        run_login_cmd(
            String::new(),
            String::new(),
            String::new(),
            tok.into(),
            String::new(),
            Output::new(true),
        )
        .unwrap()
    };

    // 1. No flag, no env, no saved endpoint: the production Cloud URL.
    login("tok_default");
    let default_url = crate::cloud_cli::DEFAULT_CLOUD_API_URL;
    assert_eq!(read(&cfg_path)["url"], default_url);
    assert_eq!(read(&cfg_path)["token"], "tok_default");
    assert_eq!(read(&cloud_path)["url"], default_url);
    assert_eq!(read(&cloud_path)["token"], "tok_default");

    // 2. XCLOOM_CLOUD_URL wins over XCLOOM_URL when nothing is saved yet.
    fs::remove_file(&cfg_path).unwrap();
    fs::remove_file(&cloud_path).unwrap();
    env.set("XCLOOM_URL", "https://second.example.com")
        .set("XCLOOM_CLOUD_URL", "https://first.example.com/");
    login("tok_env");
    assert_eq!(read(&cfg_path)["url"], "https://first.example.com");
    assert_eq!(read(&cloud_path)["url"], "https://first.example.com");

    // 3. A saved endpoint is kept: `--token` alone only rotates the token.
    login("tok_rotated");
    assert_eq!(read(&cfg_path)["url"], "https://first.example.com");
    assert_eq!(read(&cfg_path)["token"], "tok_rotated");
}

#[cfg(feature = "cloud-server")]
#[tokio::test]
async fn cluster_cli_rejects_path_traversal_ids_before_http_calls() {
    let err_slot = run_slots_sub(
        SlotsSub::Revoke {
            slot_id: "../admin/tokens".into(),
            url: "http://127.0.0.1:1".into(),
            ssh: String::new(),
            admin_token: "adm".into(),
        },
        Output::new(true),
    )
    .await
    .unwrap_err();
    assert!(
        err_slot.to_string().contains("invalid slot_id"),
        "{err_slot}"
    );

    let err_worker = run_workers_sub(
        WorkersSub::Rotate {
            worker_id: "../admin/tokens".into(),
            conn: AdminConnArgs {
                url: "http://127.0.0.1:1".into(),
                ssh: String::new(),
                admin_token: "adm".into(),
            },
        },
        Output::new(true),
    )
    .await
    .unwrap_err();
    assert!(
        err_worker.to_string().contains("invalid worker_id"),
        "{err_worker}"
    );

    let err_token_slot = run_tokens_sub(
        TokensSub::List {
            slot: "../admin/tokens".into(),
            conn: AdminConnArgs {
                url: "http://127.0.0.1:1".into(),
                ssh: String::new(),
                admin_token: "adm".into(),
            },
        },
        Output::new(true),
    )
    .await
    .unwrap_err();
    assert!(
        err_token_slot.to_string().contains("invalid slot_id"),
        "{err_token_slot}"
    );

    let err_token_id = run_tokens_sub(
        TokensSub::Revoke {
            token_id: "../admin/tokens".into(),
            conn: AdminConnArgs {
                url: "http://127.0.0.1:1".into(),
                ssh: String::new(),
                admin_token: "adm".into(),
            },
        },
        Output::new(true),
    )
    .await
    .unwrap_err();
    assert!(
        err_token_id.to_string().contains("invalid token_id"),
        "{err_token_id}"
    );

    let err_user_slot = run_users_sub(
        UsersSub::ResetPasskeys {
            slot_id: "../admin/tokens".into(),
            conn: AdminConnArgs {
                url: "http://127.0.0.1:1".into(),
                ssh: String::new(),
                admin_token: "adm".into(),
            },
        },
        Output::new(true),
    )
    .await
    .unwrap_err();
    assert!(
        err_user_slot.to_string().contains("invalid slot_id"),
        "{err_user_slot}"
    );
}

#[cfg(feature = "cloud-server")]
#[test]
fn server_users_reset_passkeys_subcommand_parses_cleanly() {
    use clap::Parser;
    let cli = crate::Cli::try_parse_from([
        "xcloom",
        "server",
        "users",
        "reset-passkeys",
        "alice-slot",
        "--url",
        "http://127.0.0.1:1924",
        "--admin-token",
        "adm_tok_test",
    ])
    .expect("parse server users reset-passkeys");
    let crate::Commands::Server(srv) = cli.cmd else {
        panic!("expected Commands::Server");
    };
    let Some(crate::args::ServerSub::Users {
        sub: UsersSub::ResetPasskeys { slot_id, conn },
    }) = srv.sub
    else {
        panic!("expected ServerSub::Users ResetPasskeys");
    };
    assert_eq!(slot_id, "alice-slot");
    assert_eq!(conn.url, "http://127.0.0.1:1924");
    assert_eq!(conn.admin_token, "adm_tok_test");
}

#[cfg(feature = "cloud-server")]
#[test]
fn server_keys_rotate_reencrypt_parses_remote_and_offline_flags() {
    use clap::Parser;
    let remote = crate::Cli::try_parse_from([
        "xcloom",
        "server",
        "keys",
        "rotate-reencrypt",
        "--url",
        "https://cloud.xcloom.test",
        "--admin-token",
        "adm_rot_tok",
    ])
    .expect("parse remote server keys rotate-reencrypt");
    let crate::Commands::Server(srv) = remote.cmd else {
        panic!("expected Commands::Server");
    };
    let Some(crate::args::ServerSub::Keys {
        sub: KeysSub::RotateReencrypt { state_dir, conn },
    }) = srv.sub
    else {
        panic!("expected ServerSub::Keys RotateReencrypt");
    };
    assert!(state_dir.is_none());
    assert_eq!(conn.url, "https://cloud.xcloom.test");
    assert_eq!(conn.admin_token, "adm_rot_tok");

    let offline = crate::Cli::try_parse_from([
        "xcloom",
        "server",
        "keys",
        "rotate-reencrypt",
        "--state-dir",
        "/var/lib/xcloom/state",
    ])
    .expect("parse offline server keys rotate-reencrypt");
    let crate::Commands::Server(srv2) = offline.cmd else {
        panic!("expected Commands::Server");
    };
    let Some(crate::args::ServerSub::Keys {
        sub: KeysSub::RotateReencrypt { state_dir, .. },
    }) = srv2.sub
    else {
        panic!("expected ServerSub::Keys RotateReencrypt");
    };
    assert_eq!(state_dir, Some(PathBuf::from("/var/lib/xcloom/state")));
}

#[cfg(feature = "cloud-server")]
#[test]
fn server_doctor_subcommand_parses_cleanly() {
    use clap::Parser;
    let cli = crate::Cli::try_parse_from([
        "xcloom",
        "server",
        "doctor",
        "--db",
        "/tmp/xcloom-copy.db",
        "--data-key-env",
        "STAGING_DATA_KEYS",
        "--record-receipt",
        "/tmp/doctor-receipt.json",
        "--json",
    ])
    .expect("parse server doctor");
    assert!(cli.json);
    let crate::Commands::Server(srv) = cli.cmd else {
        panic!("expected Commands::Server");
    };
    let Some(crate::args::ServerSub::Doctor {
        db,
        data_key_env,
        record_receipt,
    }) = srv.sub
    else {
        panic!("expected ServerSub::Doctor");
    };
    assert_eq!(db, PathBuf::from("/tmp/xcloom-copy.db"));
    assert_eq!(data_key_env.as_deref(), Some("STAGING_DATA_KEYS"));
    assert_eq!(
        record_receipt,
        Some(PathBuf::from("/tmp/doctor-receipt.json"))
    );
    assert!(crate::Cli::try_parse_from(["xcloom", "server", "doctor"]).is_err());
}

#[cfg(feature = "cloud-server")]
#[test]
fn server_tokens_subcommands_parse_cleanly() {
    use clap::Parser;
    let cli = crate::Cli::try_parse_from([
        "xcloom",
        "server",
        "tokens",
        "create",
        "alice-laptop",
        "--slot",
        "team-ios",
        "--scopes",
        "cas,ci,preview",
        "--expires-in-days",
        "90",
        "--url",
        "http://127.0.0.1:1924",
    ])
    .expect("parse server tokens create");
    let crate::Commands::Server(srv) = cli.cmd else {
        panic!("expected Commands::Server");
    };
    let Some(crate::args::ServerSub::Tokens {
        sub:
            TokensSub::Create {
                name,
                slot,
                scopes,
                expires_in_days,
                conn,
            },
    }) = srv.sub
    else {
        panic!("expected ServerSub::Tokens Create");
    };
    assert_eq!(name, "alice-laptop");
    assert_eq!(slot, "team-ios");
    assert_eq!(scopes, vec!["cas", "ci", "preview"]);
    assert_eq!(expires_in_days, Some(90));
    assert_eq!(conn.url, "http://127.0.0.1:1924");
}

#[test]
fn cas_serve_and_sync_direct_namespace_flags_parse_cleanly() {
    use clap::Parser;
    let serve_cli = crate::Cli::try_parse_from([
        "xcloom",
        "cas",
        "serve",
        "--listen",
        "127.0.0.1:0",
        "--storage-dir",
        "/tmp/xcloom-cas-store",
        "--token",
        "tok-1",
        "--read-only-token",
        "tok-ro",
        "--max-gb",
        "12.5",
        "--default-namespace",
        "team-ios",
        "--ready-file",
        "/tmp/ready.json",
        "--json",
    ])
    .expect("parse cas serve");
    let crate::Commands::Cas {
        sub: CasSub::Serve(args),
    } = serve_cli.cmd
    else {
        panic!("expected Commands::Cas Serve");
    };
    assert_eq!(args.listen, "127.0.0.1:0");
    assert_eq!(args.tokens, vec!["tok-1"]);
    assert_eq!(args.read_only_tokens, vec!["tok-ro"]);
    assert_eq!(args.default_namespace, "team-ios");
    assert!(args.json);

    let sync_cli = crate::Cli::try_parse_from([
        "xcloom",
        "cas",
        "sync-direct",
        "--cas-dir",
        "/tmp/direct-cas",
        "--remote-cas",
        "http://127.0.0.1:1925",
        "--namespace",
        "team-ios",
        "--push",
        "--json",
    ])
    .expect("parse cas sync-direct --namespace");
    let crate::Commands::Cas {
        sub: CasSub::SyncDirect(sync),
    } = sync_cli.cmd
    else {
        panic!("expected Commands::Cas SyncDirect");
    };
    assert_eq!(sync.namespace.as_deref(), Some("team-ios"));
}
