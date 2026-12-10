//! Live loopback HTTP integration tests for Cloud v1 CLI workflows:
//! - `xcloom login` (device-code flow) -> `xcloom whoami` -> `xcloom logout`
//! - `--remote-cas auto` resolution & fail-closed behavior when logged out
//! - `xcloom preview --persist` direct `.ipa` upload + manifest.plist + HTTP 206
//! - `xcloom diff-ui --dry-run-comment` uploading nothing, and `--upload` with it injecting hosted
//!   image URLs into the dry-run PR card

use crate::cloud_cli::{
    format_whoami_human, report_local_build_to_cloud, run_cloud_device_login_with_poll_interval,
    run_login_status_cmd, run_logout_cmd, run_whoami_cmd,
};
use crate::diff_ui_cli::{execute_diff_ui, DiffUiOptions};
use crate::doctor_cloud::{format_line, health_findings, probe_whoami, PROBE_TIMEOUT};
use crate::output::{error_code, Output};
use crate::preview_cli::{execute_preview, PreviewOptions};
use serde_json::json;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use xcloom_core::config::CloudCredentials;
use xcloom_pack::zip_parallel::pack_directory_to_ipa_zip;
use xcloom_server::authz::payer::PAST_DUE_GRACE_SECS;
use xcloom_server::authz::SessionRef;
use xcloom_server::store::{
    now_f64, ClusterPolicy, HostedBetaConfig, ServerSettings, Store, UpsertBillingAccountRequest,
    SESSION_COOKIE_NAME,
};
use xcloom_sim::png_diff::{encode_png_rgba, RgbaImage};
use xcloom_worker::resolve_direct_remote_cas_config;

async fn spawn_local_cloud_server() -> (
    tempfile::TempDir,
    Arc<Store>,
    String,
    tokio::task::JoinHandle<()>,
) {
    let td = tempfile::tempdir().unwrap();
    let sd = td.path().join("state");
    for sub in ["sources", "blobs", "artifacts", "logs"] {
        fs::create_dir_all(sd.join(sub)).unwrap();
    }
    let settings = ServerSettings {
        sources_dir: sd.join("sources"),
        blobs_dir: sd.join("blobs"),
        artifacts_dir: sd.join("artifacts"),
        logs_dir: sd.join("logs"),
        db_path: sd.join("xcloom.db"),
        state_dir: sd,
        static_dir: None,
        s3_endpoint: String::new(),
        s3_worker_endpoint: String::new(),
        s3_region: "auto".into(),
        s3_access_key: "xcloom".into(),
        s3_secret_key: String::new(),
        s3_root: String::new(),
        public_url: String::new(),
        affinity_wait_sec: 0.1,
        local_readonly: true,
        admin_token: "adm_cli_test".into(),
        worker_token: "wrk_cli_test".into(),
    };
    let store = Store::open(settings).unwrap();
    let app = xcloom_server::build_router(store.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (td, store, format!("http://{addr}"), handle)
}

fn make_minimal_test_ipa(dest_dir: &Path) -> std::path::PathBuf {
    let stage = dest_dir.join("ipa_stage");
    let app_dir = stage.join("Payload").join("Demo.app");
    fs::create_dir_all(&app_dir).unwrap();
    let mut dict = plist::Dictionary::new();
    dict.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String("dev.xcloom.demo".into()),
    );
    dict.insert(
        "CFBundleDisplayName".into(),
        plist::Value::String("Demo".into()),
    );
    dict.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String("2.3.0".into()),
    );
    dict.insert("CFBundleVersion".into(), plist::Value::String("42".into()));
    let mut xml = Vec::new();
    plist::Value::Dictionary(dict)
        .to_writer_xml(&mut xml)
        .unwrap();
    fs::write(app_dir.join("Info.plist"), xml).unwrap();
    fs::write(app_dir.join("Demo"), b"fake-macho-bytes-for-preview-test").unwrap();
    let ipa_path = dest_dir.join("Demo.ipa");
    pack_directory_to_ipa_zip(&stage, &["Payload"], &ipa_path).unwrap();
    ipa_path
}

fn make_solid_png(w: u32, h: u32, rgba: [u8; 4]) -> Vec<u8> {
    encode_png_rgba(&RgbaImage {
        width: w,
        height: h,
        pixels: rgba.repeat((w as usize) * (h as usize)),
    })
    .unwrap()
}

#[tokio::test]
async fn cloud_cli_device_login_remote_cas_auto_preview_persist_and_diff_ui_dry_run_upload() {
    let mut env = xcloom_test_support::EnvGuard::cleared(&[
        "XCLOOM_TOKEN",
        "XCLOOM_CLOUD_URL",
        "XCLOOM_URL",
        "XCLOOM_REMOTE_CAS_URL",
        "XCLOOM_REMOTE_CAS_TOKEN",
    ]);
    let (td, store, base, srv) = spawn_local_cloud_server().await;
    let creds_path = td.path().join("cloud.json");

    env.set("XCLOOM_CLOUD_CONFIG", &creds_path);

    // 1. Before login, `--remote-cas auto` resolves to None and says why.
    assert!(
        resolve_direct_remote_cas_config(Some("auto"), None, false, false, td.path(), None)
            .is_none()
    );
    assert!(matches!(
        xcloom_worker::resolve_direct_remote_cas(Some("auto"), None, false, false, td.path(), None),
        xcloom_worker::RemoteCasResolution::AutoNotLoggedIn
    ));
    assert!(matches!(
        xcloom_worker::resolve_direct_remote_cas(None, None, false, false, td.path(), None),
        xcloom_worker::RemoteCasResolution::Off
    ));

    // 2. Device-code login: background task approves the pending user_code from SQLite via HTTP.
    let base_for_approve = base.clone();
    let db_path = store.settings.db_path.clone();
    let approver = tokio::spawn(async move {
        let http = xcloom_core::http_client::loopback_client();
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(20));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        for _ in 0..250 {
            tick.tick().await;
            let code_opt: Option<String> =
                rusqlite::Connection::open(&db_path).ok().and_then(|conn| {
                    conn.query_row(
                        "SELECT user_code FROM device_auth_codes WHERE status = 'pending' LIMIT 1",
                        [],
                        |r| r.get(0),
                    )
                    .ok()
                });
            if let Some(uc) = code_opt {
                let r = http
                    .post(format!("{base_for_approve}/v1/auth/device/approve"))
                    .bearer_auth("adm_cli_test")
                    .json(&json!({ "user_code": uc, "slot_id": "default" }))
                    .send()
                    .await
                    .unwrap();
                assert!(r.status().is_success());
                return;
            }
        }
        panic!("timed out waiting for device_auth_codes row");
    });

    run_cloud_device_login_with_poll_interval(
        &base,
        Some("http://127.0.0.1:8789"),
        None,
        true,
        30,
        Some(std::time::Duration::from_millis(25)),
        Output::new(false),
    )
    .await
    .unwrap();
    approver.await.unwrap();

    // Verify 0600 credentials persisted and whoami succeeds.
    let saved = CloudCredentials::load_from(&creds_path);
    assert_eq!(saved.url, base);
    assert!(saved.token.starts_with("xcloom_tok_"));
    assert_eq!(saved.org_slug, "default");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&creds_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    run_whoami_cmd("", "", Output::new(false)).await.unwrap();

    // 3. After login, `--remote-cas auto` resolves straight to the Cloud URL + token!
    let cas_cfg =
        resolve_direct_remote_cas_config(Some("auto"), None, false, false, td.path(), None)
            .expect("auto remote-cas resolves after login");
    assert_eq!(cas_cfg.base_url, base);
    assert_eq!(cas_cfg.bearer_token.as_deref(), Some(saved.token.as_str()));

    // 4. `xcloom preview --target Demo.ipa --persist --passcode demo-pass-42` uploads to `/v1/previews`.
    let ipa_path = make_minimal_test_ipa(td.path());
    let prev = execute_preview(
        &PreviewOptions {
            repo: td.path().to_path_buf(),
            target: Some(ipa_path),
            persist: true,
            passcode: Some("demo-pass-42".to_string()),
            json: true,
            ..Default::default()
        },
        false,
    )
    .await
    .unwrap();
    assert_eq!(prev["ok"], true);
    assert_eq!(prev["status"], "persisted");
    assert_eq!(prev["bundle_id"], "dev.xcloom.demo");
    assert_eq!(prev["passcode_protected"], true);
    assert!(prev["manifest_url"].as_str().unwrap().contains("/p/"));
    let ipa_url = prev["ipa_url"].as_str().unwrap();
    let http = xcloom_core::http_client::loopback_client();
    let range_res = http
        .get(ipa_url)
        .header("X-Preview-Passcode", "demo-pass-42")
        .header("Range", "bytes=0-15")
        .send()
        .await
        .unwrap();
    assert_eq!(range_res.status(), reqwest::StatusCode::PARTIAL_CONTENT);
    assert_eq!(range_res.bytes().await.unwrap().len(), 16);

    // 5. `xcloom diff-ui --dry-run-comment` alone uploads nothing and the card points at the local
    //    matrix image; with `--upload` it uploads to `/v1/audits` and the card embeds hosted URLs.
    let base_dir = td.path().join("ui_base");
    let head_dir = td.path().join("ui_head");
    let out_dir = td.path().join("ui_out");
    fs::create_dir_all(&base_dir).unwrap();
    fs::create_dir_all(&head_dir).unwrap();
    fs::write(
        base_dir.join("light_standard.png"),
        make_solid_png(16, 16, [240, 240, 240, 255]),
    )
    .unwrap();
    fs::write(
        head_dir.join("light_standard.png"),
        make_solid_png(16, 16, [240, 240, 240, 255]),
    )
    .unwrap();

    let dry_run_opts = DiffUiOptions {
        repo: td.path().to_path_buf(),
        base_dir: Some(base_dir),
        head_dir: Some(head_dir),
        out_dir: Some(out_dir),
        dry_run_comment: true,
        json: true,
        ..Default::default()
    };
    let local_only = execute_diff_ui(&dry_run_opts).await.unwrap();
    assert!(
        local_only.cloud_audit.is_none(),
        "a dry run must not upload: {:?}",
        local_only.cloud_audit
    );
    let local_card = local_only.pr_comment.expect("dry-run PR comment rendered");
    assert!(local_card.dry_run);
    assert!(
        local_card.body.contains("diff-matrix.png")
            && !local_card.body.contains(&format!("{base}/a/")),
        "a dry-run card without --upload must reference the local matrix, got:\n{}",
        local_card.body
    );

    let diff_out = execute_diff_ui(&DiffUiOptions {
        upload: true,
        ..dry_run_opts
    })
    .await
    .unwrap();
    let audit = diff_out
        .cloud_audit
        .expect("--upload uploads the diff-ui audit");
    let comp_url = audit["composite_image_url"].as_str().unwrap();
    let base_img_url = audit["base_image_url"]
        .as_str()
        .expect("diff-ui upload must populate base_image_url for before/after slider");
    let head_img_url = audit["head_image_url"]
        .as_str()
        .expect("diff-ui upload must populate head_image_url for before/after slider");
    let diff_img_url = audit["diff_image_url"]
        .as_str()
        .expect("diff-ui upload must populate diff_image_url");
    assert!(comp_url.starts_with(&format!("{base}/a/")));
    assert!(base_img_url.starts_with(&format!("{base}/a/")));
    assert!(head_img_url.starts_with(&format!("{base}/a/")));
    assert!(diff_img_url.starts_with(&format!("{base}/a/")));
    assert!(audit.as_object().unwrap().contains_key("pr_number"));
    assert!(audit["pr_number"].is_null());
    assert!(audit.as_object().unwrap().contains_key("html_report_url"));
    assert_eq!(diff_out.report.states[0].label, "Light 16x16");
    let pr = diff_out.pr_comment.expect("dry-run PR comment rendered");
    assert!(pr.dry_run);
    assert!(
        pr.body.contains(comp_url),
        "PR Markdown card must embed hosted composite_image_url ({comp_url}), got:\n{}",
        pr.body
    );

    // Verify the hosted composite, base, and head PNGs are all downloadable.
    for url in [comp_url, base_img_url, head_img_url, diff_img_url] {
        let img_resp = http.get(url).send().await.unwrap();
        assert_eq!(img_resp.status(), reqwest::StatusCode::OK);
        let img_bytes = img_resp.bytes().await.unwrap();
        assert!(img_bytes.starts_with(b"\x89PNG"));
    }

    // 5b. `report_local_build_to_cloud` on a git repo with an `owner/repo` origin slug must
    //     send a valid safe `repo_id` (no `/`), preserve `repo_name`, and not double-count builds.
    let git_repo = td.path().join("sample-app");
    fs::create_dir_all(&git_repo).unwrap();
    let run_git = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .current_dir(&git_repo)
            .args(args)
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    };
    run_git(&["init", "-q"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test"]);
    run_git(&[
        "remote",
        "add",
        "origin",
        "https://github.com/acme/sample-food-truck.git",
    ]);
    fs::write(git_repo.join("README.md"), "demo\n").unwrap();
    run_git(&["add", "README.md"]);
    run_git(&["commit", "-q", "-m", "init"]);
    // Detach HEAD to verify `branch` is normalized to "" (never literal "HEAD") while `commit_sha` stays set.
    run_git(&["checkout", "-q", "--detach", "HEAD"]);

    let cloud_build = report_local_build_to_cloud(
        &base,
        &saved.token,
        &git_repo,
        &json!({
            "status": "succeeded",
            "engine": "direct",
            "scheme": "FoodTruck",
            "xcode_version": "27.2",
            "total_seconds": 4.2,
            "cache_hits": 12,
            "cache_misses": 3,
            "remote_cas_pulled": 12,
            "remote_cas_pushed": 3,
        }),
        "build",
    )
    .await
    .unwrap();
    assert!(!cloud_build["cloud_build_id"]
        .as_str()
        .unwrap_or("")
        .is_empty());
    assert_eq!(cloud_build["repo_name"], "acme/sample-food-truck");

    let dash: serde_json::Value = http
        .get(format!("{base}/v1/dashboard"))
        .bearer_auth(&saved.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dash["window_7d"]["builds_count"], 1);
    assert_eq!(dash["window_7d"]["direct_builds_count"], 1);
    assert_eq!(dash["window_7d"]["cas_hit_rate_pct"], 80.0);
    assert!(
        dash["window_7d"]["estimated_xcode_minutes_saved"].is_null(),
        "builds without measured estimated_saved_ms must report null instead of 0.0"
    );
    assert_eq!(dash["builds"].as_array().unwrap().len(), 1);
    assert_eq!(dash["builds"][0]["repo_name"], "acme/sample-food-truck");
    assert_eq!(dash["builds"][0]["engine"], "direct");
    assert_eq!(dash["builds"][0]["branch"], "");
    assert_eq!(dash["builds"][0]["required_xcode"], "27.2");
    assert!(!dash["builds"][0]["commit_sha"]
        .as_str()
        .unwrap_or("")
        .is_empty());

    // 5c. Strict same-kind baseline pairing (never mixes cold vs incremental vs noop, and never
    //     uses cold direct as an Xcode baseline):
    //     - Recording a `cold` xcodebuild (27.3s) MUST NOT pair against the earlier `incremental`
    //       direct build (4.2s, hits=12, misses=3) or a `noop` direct build (0.9s, hits=15, misses=0).
    //     - Only a same-kind `cold` direct build (8.3s, hits=0, misses=20) pairs with `cold`
    //       xcodebuild (saving 19.0s), and an `incremental` xcodebuild (16.2s) pairs ONLY with
    //       the `incremental` direct build (4.2s, saving 12.0s) -> total 31.0s = 0.5 min across
    //       measured_builds=2 out of 5 builds.
    report_local_build_to_cloud(
        &base,
        &saved.token,
        &git_repo,
        &json!({
            "status": "succeeded",
            "engine": "xcodebuild",
            "scheme": "FoodTruck",
            "xcode_version": "27.2",
            "total_seconds": 27.3,
            "cache_hits": 0,
            "cache_misses": 20,
        }),
        "build",
    )
    .await
    .unwrap();
    report_local_build_to_cloud(
        &base,
        &saved.token,
        &git_repo,
        &json!({
            "status": "succeeded",
            "engine": "direct",
            "scheme": "FoodTruck",
            "xcode_version": "27.2",
            "total_seconds": 0.9,
            "cache_hits": 15,
            "cache_misses": 0,
        }),
        "build",
    )
    .await
    .unwrap();
    let dash_cross_kind: serde_json::Value = http
        .get(format!("{base}/v1/dashboard"))
        .bearer_auth(&saved.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        dash_cross_kind["window_7d"]["estimated_xcode_minutes_saved"].is_null(),
        "cold xcodebuild must NEVER pair against incremental or noop direct builds"
    );
    assert_eq!(dash_cross_kind["window_7d"]["measured_builds"], 0);

    // Now add a same-kind `cold` direct build (8.3s) and an `incremental` xcodebuild (16.2s).
    report_local_build_to_cloud(
        &base,
        &saved.token,
        &git_repo,
        &json!({
            "status": "succeeded",
            "engine": "direct",
            "scheme": "FoodTruck",
            "xcode_version": "27.2",
            "total_seconds": 8.3,
            "cache_hits": 0,
            "cache_misses": 20,
        }),
        "build",
    )
    .await
    .unwrap();
    report_local_build_to_cloud(
        &base,
        &saved.token,
        &git_repo,
        &json!({
            "status": "succeeded",
            "engine": "xcodebuild",
            "scheme": "FoodTruck",
            "xcode_version": "27.2",
            "total_seconds": 16.2,
            "cache_hits": 12,
            "cache_misses": 3,
        }),
        "build",
    )
    .await
    .unwrap();
    let dash_saved: serde_json::Value = http
        .get(format!("{base}/v1/dashboard"))
        .bearer_auth(&saved.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dash_saved["window_7d"]["builds_count"], 5);
    assert_eq!(dash_saved["window_7d"]["direct_builds_count"], 3);
    assert_eq!(dash_saved["window_7d"]["measured_builds"], 2);
    assert_eq!(
        dash_saved["window_7d"]["estimated_xcode_minutes_saved"],
        0.5
    );
    let stats_saved: serde_json::Value = http
        .get(format!("{base}/v1/dashboard/stats?window=7d"))
        .bearer_auth(&saved.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stats_saved["current"]["xcode_minutes_saved"], 0.5);
    assert_eq!(stats_saved["current"]["measured_builds"], 2);

    // 6. Logout clears credentials and `--remote-cas auto` fails closed again.
    // `xcloom logout` revokes the saved token on the server before deleting it locally.
    run_logout_cmd(Output::new(false)).await.unwrap();
    let after_logout = xcloom_core::http_client::loopback_client()
        .get(format!("{base}/v1/auth/whoami"))
        .bearer_auth(&saved.token)
        .send()
        .await
        .unwrap();
    assert_eq!(after_logout.status(), reqwest::StatusCode::UNAUTHORIZED);
    assert!(!creds_path.exists());
    assert!(
        resolve_direct_remote_cas_config(Some("auto"), None, false, false, td.path(), None)
            .is_none()
    );

    drop(env);
    srv.abort();
}

#[tokio::test]
async fn wave6_xray_upload_cli_roundtrip() {
    let _env = xcloom_test_support::EnvGuard::new();
    let (td, store, base, srv) = spawn_local_cloud_server().await;

    let now = 1_700_000_000.0;
    let user = store
        .upsert_github_user_at(91001, "xray-cli", "Xray CLI", "", now)
        .unwrap();
    let tok = store
        .create_cloud_token_at(&user.slot_id, "ci-xray", Some(&["ci".into()]), None, now)
        .unwrap()
        .token;

    // Baseline succeeded build on main + candidate PR build.
    let (b1, _) = store
        .enqueue_build(
            &user.slot_id,
            "acme/demo",
            "build",
            "main",
            "Demo",
            &json!({ "github_repo": "acme/demo", "branch": "main", "base_branch": "main" }),
        )
        .unwrap();
    let b1_id = b1["build_id"].as_str().unwrap().to_string();
    let hb = xcloom_server::store::WorkerHeartbeat {
        worker_id: "mac-cli-xray".into(),
        xcode_version: "26.0".into(),
        xcode_build: "26A100".into(),
        swift_version: "6.2".into(),
        arch: "arm64".into(),
        cores: 8,
        role: xcloom_server::store::WorkerRole::Auto,
        accept_untrusted: true,
        registered: true,
        last_seen: now,
        ..Default::default()
    };
    store.register_worker(hb.clone());
    let lease1 = store.claim_job(&hb).unwrap()["lease_id"]
        .as_str()
        .unwrap()
        .to_string();
    store
        .finish_build_leased(
            &b1_id,
            "mac-cli-xray",
            &lease1,
            &json!({ "ok": true, "total_seconds": 1.0 }),
        )
        .unwrap();

    let base_app = td.path().join("Base.app");
    fs::create_dir_all(&base_app).unwrap();
    fs::write(base_app.join("Demo"), vec![b'A'; 4_000]).unwrap();
    fs::write(base_app.join("Assets.car"), vec![b'B'; 2_000]).unwrap();
    let base_report = xcloom_xray::analyze_target(&base_app).unwrap();

    let resp1 = crate::cloud_cli::upload_build_xray(
        &b1_id,
        Some(&base),
        Some(&tok),
        &base_report,
        Some("main"),
    )
    .await
    .unwrap();
    assert_eq!(resp1["ok"], json!(true));
    assert!(
        resp1["diff"]["baseline_build_id"].is_null(),
        "first baseline has no prior baseline_build_id: {resp1}"
    );

    let (b2, _) = store
        .enqueue_build(
            &user.slot_id,
            "acme/demo",
            "build",
            "feat/size",
            "Demo",
            &json!({ "github_repo": "acme/demo", "branch": "feat/size", "base_branch": "main" }),
        )
        .unwrap();
    let b2_id = b2["build_id"].as_str().unwrap().to_string();

    let head_app = td.path().join("Head.app");
    fs::create_dir_all(&head_app).unwrap();
    fs::write(head_app.join("Demo"), vec![b'A'; 5_500]).unwrap();
    fs::write(head_app.join("Assets.car"), vec![b'B'; 2_000]).unwrap();
    let head_report = xcloom_xray::analyze_target(&head_app).unwrap();

    let resp2 = crate::cloud_cli::upload_build_xray(
        &b2_id,
        Some(&base),
        Some(&tok),
        &head_report,
        Some("main"),
    )
    .await
    .unwrap();
    assert_eq!(resp2["ok"], json!(true));
    assert_eq!(resp2["diff"]["delta_bytes"], json!(1_500));
    assert_eq!(resp2["diff"]["baseline_build_id"], json!(b1_id));

    let http = xcloom_core::http_client::loopback_client();
    let detail: serde_json::Value = http
        .get(format!("{base}/v1/builds/{b2_id}"))
        .bearer_auth(&tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(detail["xray"]["delta_bytes"], json!(1_500));
    assert_eq!(detail["xray"]["baseline_branch"], json!("main"));

    srv.abort();
}

async fn spawn_hosted_team_cloud_server() -> (
    tempfile::TempDir,
    Arc<Store>,
    String,
    tokio::task::JoinHandle<()>,
) {
    let td = tempfile::tempdir().unwrap();
    let sd = td.path().join("state");
    for sub in ["sources", "blobs", "artifacts", "logs"] {
        fs::create_dir_all(sd.join(sub)).unwrap();
    }
    let settings = ServerSettings {
        sources_dir: sd.join("sources"),
        blobs_dir: sd.join("blobs"),
        artifacts_dir: sd.join("artifacts"),
        logs_dir: sd.join("logs"),
        db_path: sd.join("xcloom.db"),
        state_dir: sd,
        static_dir: None,
        s3_endpoint: String::new(),
        s3_worker_endpoint: String::new(),
        s3_region: "auto".into(),
        s3_access_key: "xcloom".into(),
        s3_secret_key: String::new(),
        s3_root: String::new(),
        public_url: String::new(),
        affinity_wait_sec: 0.1,
        local_readonly: false,
        admin_token: "adm_cli_test".into(),
        worker_token: "wrk_cli_test".into(),
    };
    let policy = ClusterPolicy {
        beta: HostedBetaConfig {
            hosted_beta_mode: true,
            beta_min_github_age_days: 0,
            team_workspaces: true,
            relay_shared_secret: "relay_cli_team_test".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    let store = Store::open_with_policy(settings, policy).unwrap();
    let app = xcloom_server::build_router(store.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (td, store, format!("http://{addr}"), handle)
}

#[tokio::test]
async fn team_workspace_login_whoami_status_and_doctor_across_grace_payer_hold_and_pause() {
    let mut env = xcloom_test_support::EnvGuard::cleared(&[
        "XCLOOM_TOKEN",
        "XCLOOM_CLOUD_URL",
        "XCLOOM_URL",
        "XCLOOM_REMOTE_CAS_URL",
        "XCLOOM_REMOTE_CAS_TOKEN",
    ]);
    let (td, store, base, srv) = spawn_hosted_team_cloud_server().await;
    let creds_path = td.path().join("cloud.json");
    env.set("XCLOOM_CLOUD_CONFIG", &creds_path);

    let now = now_f64();
    let owner = store
        .upsert_email_user_at("payer@example.com", now)
        .unwrap()
        .user;
    let (sess, cookie_val) = store
        .create_user_session_at(&owner, "password", None, now)
        .unwrap();
    let owner_cookie = format!("{SESSION_COOKIE_NAME}={cookie_val}");

    store
        .upsert_billing_account_at(
            &UpsertBillingAccountRequest {
                slot_id: owner.slot_id.clone(),
                plan: "team".into(),
                status: "active".into(),
                stripe_customer_id: Some(format!("cus_{}", owner.slot_id)),
                stripe_subscription_id: Some(format!("sub_{}", owner.slot_id)),
                monthly_free_minutes: 0,
                rate_cents_per_min: 10,
                credit_balance_cents: None,
                enforce_quota: false,
            },
            now,
        )
        .unwrap();

    let team_ws = store
        .create_team_workspace_at(
            &owner,
            SessionRef {
                anchor: &owner.auth_anchor,
                session_id: &sess.session_id,
            },
            "Acme Mobile",
            now,
        )
        .unwrap();
    let team_slot = team_ws.slot_id.clone();

    // Put the personal payer into `past_due` 1 hour ago so the team workspace enters the active
    // 3-day grace window (existing runs/tokens continue, `payer_grace_until` is surfaced).
    let past_due_evt = json!({
        "id": "evt_cli_team_past_due_1",
        "type": "customer.subscription.updated",
        "created": (now - 3600.0) as i64,
        "data": {
            "object": {
                "id": format!("sub_{}", owner.slot_id),
                "customer": format!("cus_{}", owner.slot_id),
                "status": "past_due",
                "metadata": { "slot_id": owner.slot_id, "plan": "team" }
            }
        }
    });
    store
        .process_stripe_webhook_at(&past_due_evt, now - 3595.0)
        .unwrap();

    // 1. Device login with `--workspace <team_slot>` against real `/v1/auth/device/start`,
    //    `/v1/auth/device/approve` (verifying `workspace_required` when omitted), and `/v1/auth/device/poll`.
    let base_approve = base.clone();
    let db_path = store.settings.db_path.clone();
    let cookie_approve = owner_cookie.clone();
    let team_slot_approve = team_slot.clone();
    let approver = tokio::spawn(async move {
        let http = xcloom_core::http_client::loopback_client();
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(20));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        for _ in 0..250 {
            tick.tick().await;
            let code_opt: Option<String> =
                rusqlite::Connection::open(&db_path).ok().and_then(|conn| {
                    conn.query_row(
                        "SELECT user_code FROM device_auth_codes WHERE status = 'pending' LIMIT 1",
                        [],
                        |r| r.get(0),
                    )
                    .ok()
                });
            if let Some(uc) = code_opt {
                // Multi-workspace user approving without `workspace` gets 400 `workspace_required`.
                let missing_ws = http
                    .post(format!("{base_approve}/v1/auth/device/approve"))
                    .header("Cookie", &cookie_approve)
                    .header("Origin", &base_approve)
                    .json(&json!({ "user_code": uc }))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(missing_ws.status(), reqwest::StatusCode::BAD_REQUEST);
                let missing_body: serde_json::Value = missing_ws.json().await.unwrap();
                assert_eq!(missing_body["code"], json!("workspace_required"));

                // Approving with the requested team workspace succeeds.
                let ok_resp = http
                    .post(format!("{base_approve}/v1/auth/device/approve"))
                    .header("Cookie", &cookie_approve)
                    .header("Origin", &base_approve)
                    .json(&json!({ "user_code": uc, "workspace": team_slot_approve }))
                    .send()
                    .await
                    .unwrap();
                assert!(
                    ok_resp.status().is_success(),
                    "approve failed: {} {}",
                    ok_resp.status(),
                    ok_resp.text().await.unwrap_or_default()
                );
                return;
            }
        }
        panic!("timed out waiting for device_auth_codes row");
    });

    run_cloud_device_login_with_poll_interval(
        &base,
        Some("http://127.0.0.1:8789"),
        Some(&team_slot),
        true,
        30,
        Some(std::time::Duration::from_millis(20)),
        Output::new(false),
    )
    .await
    .unwrap();
    approver.await.unwrap();

    let saved = CloudCredentials::load_from(&creds_path);
    assert_eq!(saved.url, base);
    assert_eq!(saved.org_slug, team_slot);
    assert_eq!(saved.plan_id, "team");
    assert!(saved.token.starts_with("xcloom_tok_"));

    // Verify `POST /v1/auth/device/poll` also returns `payer_grace_until` during active grace.
    let http = xcloom_core::http_client::loopback_client();
    let start_check: serde_json::Value = http
        .post(format!("{base}/v1/auth/device/start"))
        .json(&json!({ "client_name": "xcloom-cli", "workspace": team_slot }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let approve_check = http
        .post(format!("{base}/v1/auth/device/approve"))
        .header("Cookie", &owner_cookie)
        .header("Origin", &base)
        .json(&json!({
            "user_code": start_check["user_code"].as_str().unwrap(),
            "workspace": team_slot
        }))
        .send()
        .await
        .unwrap();
    assert!(approve_check.status().is_success());
    let poll_check: serde_json::Value = http
        .post(format!("{base}/v1/auth/device/poll"))
        .json(&json!({ "device_code": start_check["device_code"].as_str().unwrap() }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(poll_check["status"], json!("approved"));
    assert_eq!(poll_check["org_slug"], json!(team_slot));
    assert!(
        poll_check["payer_grace_until"].as_f64().is_some(),
        "expected payer_grace_until in real device/poll response: {poll_check}"
    );

    // Real GET /v1/auth/whoami during 3-day past_due grace returns 200 with workspace metadata + payer_grace_until.
    let whoami_resp = http
        .get(format!("{base}/v1/auth/whoami"))
        .bearer_auth(&saved.token)
        .send()
        .await
        .unwrap();
    assert_eq!(whoami_resp.status(), reqwest::StatusCode::OK);
    let whoami_json: serde_json::Value = whoami_resp.json().await.unwrap();
    assert_eq!(whoami_json["org_slug"], json!(team_slot));
    assert_eq!(whoami_json["workspace_kind"], json!("team"));
    assert_eq!(whoami_json["workspace_name"], json!("Acme Mobile"));
    assert_eq!(whoami_json["role"], json!("owner"));
    assert_eq!(whoami_json["plan_id"], json!("team"));
    assert!(
        whoami_json["payer_grace_until"].as_f64().is_some(),
        "expected payer_grace_until in real whoami response: {whoami_json}"
    );
    assert!(whoami_json["workspace_hold"].is_null(), "{whoami_json}");

    let rendered = format_whoami_human(&base, &whoami_json);
    assert!(
        rendered.contains(&format!("Workspace   : {team_slot} (Acme Mobile, team)")),
        "{rendered}"
    );
    assert!(rendered.contains("Role        : owner"), "{rendered}");
    assert!(
        rendered.contains("Grace       : payer billing past_due, 3-day grace until"),
        "{rendered}"
    );

    // CLI commands succeed during grace.
    run_whoami_cmd("", "", Output::new(false)).await.unwrap();
    run_login_status_cmd("", "", Output::new(false))
        .await
        .unwrap();

    // `doctor_cloud::probe_whoami` surfaces the active 3-day grace warning against the real server.
    let grace_probe = probe_whoami(&base, &saved.token, PROBE_TIMEOUT).await;
    assert_eq!(grace_probe["status"], json!("ok"));
    assert_eq!(grace_probe["workspace_kind"], json!("team"));
    assert_eq!(grace_probe["workspace_name"], json!("Acme Mobile"));
    assert!(grace_probe["payer_grace_until"].as_f64().is_some());
    let grace_line = format_line(&grace_probe);
    assert!(grace_line.contains("[!!]"), "{grace_line}");
    assert!(grace_line.contains("past_due grace until"), "{grace_line}");
    let grace_findings = health_findings(&json!({ "cloud_probe": grace_probe }));
    assert_eq!(grace_findings.len(), 1);
    assert!(grace_findings[0].message.contains("3-day grace until"));

    // 2. Expire the 3-day grace window -> real server returns 402 `payer_plan_inactive` (`past_due_expired`).
    {
        let conn = rusqlite::Connection::open(&store.settings.db_path).unwrap();
        conn.execute(
            "UPDATE billing_accounts SET past_due_since = ?1 WHERE slot_id = ?2",
            rusqlite::params![now - PAST_DUE_GRACE_SECS - 60.0, owner.slot_id],
        )
        .unwrap();
    }

    let err_whoami_held = run_whoami_cmd("", "", Output::new(false))
        .await
        .unwrap_err();
    assert_eq!(error_code(&err_whoami_held), "payer_plan_inactive");
    assert!(
        err_whoami_held.to_string().contains(&team_slot),
        "{err_whoami_held:#}"
    );
    assert!(
        err_whoami_held.to_string().contains("3-day grace period"),
        "{err_whoami_held:#}"
    );
    let err_status_held = run_login_status_cmd("", "", Output::new(false))
        .await
        .unwrap_err();
    assert_eq!(error_code(&err_status_held), "payer_plan_inactive");
    assert!(
        err_status_held.to_string().contains(&team_slot),
        "{err_status_held:#}"
    );

    let held_probe = probe_whoami(&base, &saved.token, PROBE_TIMEOUT).await;
    assert_eq!(held_probe["status"], json!("held"));
    assert_eq!(held_probe["code"], json!("payer_plan_inactive"));
    assert_eq!(held_probe["reason"], json!("past_due_expired"));
    assert!(format_line(&held_probe).contains("payer_plan_inactive"));
    let held_findings = health_findings(&json!({ "cloud_probe": held_probe }));
    assert_eq!(held_findings.len(), 1);
    assert!(held_findings[0].message.contains("payer_plan_inactive"));

    // Operator/session GET /v1/auth/whoami on held workspace surfaces `workspace_hold` in 200 JSON.
    let op_held: serde_json::Value = http
        .get(format!("{base}/v1/auth/whoami?slot_id={team_slot}"))
        .bearer_auth("adm_cli_test")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(op_held["workspace_hold"], json!("payer_plan_inactive"));
    assert_eq!(op_held["workspace_hold_reason"], json!("past_due_expired"));
    assert!(op_held["payer_grace_until"].is_null());

    // 3. Restore payer billing to active and pause the team slot -> real server returns 403 `slot_paused`.
    let active_evt = json!({
        "id": "evt_cli_team_active_1",
        "type": "customer.subscription.updated",
        "created": (now + 10.0) as i64,
        "data": {
            "object": {
                "id": format!("sub_{}", owner.slot_id),
                "customer": format!("cus_{}", owner.slot_id),
                "status": "active",
                "metadata": { "slot_id": owner.slot_id, "plan": "team" }
            }
        }
    });
    store
        .process_stripe_webhook_at(&active_evt, now + 15.0)
        .unwrap();
    let (pause_status, _) = store.update_slot(&team_slot, Some(true), None);
    assert_eq!(pause_status, 200);

    let err_whoami_paused = run_whoami_cmd("", "", Output::new(false))
        .await
        .unwrap_err();
    assert_eq!(error_code(&err_whoami_paused), "slot_paused");
    assert!(
        err_whoami_paused.to_string().contains(&team_slot),
        "{err_whoami_paused:#}"
    );
    assert!(
        err_whoami_paused
            .to_string()
            .contains("paused by an operator"),
        "{err_whoami_paused:#}"
    );
    let err_status_paused = run_login_status_cmd("", "", Output::new(false))
        .await
        .unwrap_err();
    assert_eq!(error_code(&err_status_paused), "slot_paused");

    let paused_probe = probe_whoami(&base, &saved.token, PROBE_TIMEOUT).await;
    assert_eq!(paused_probe["status"], json!("forbidden"));
    assert_eq!(paused_probe["code"], json!("slot_paused"));
    assert!(format_line(&paused_probe).contains("workspace paused by an operator (slot_paused"));
    let paused_findings = health_findings(&json!({ "cloud_probe": paused_probe }));
    assert_eq!(paused_findings.len(), 1);
    assert!(paused_findings[0].message.contains("slot_paused"));

    let op_paused: serde_json::Value = http
        .get(format!("{base}/v1/auth/whoami?slot_id={team_slot}"))
        .bearer_auth("adm_cli_test")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(op_paused["workspace_hold"], json!("admin_paused"));
    assert!(op_paused["workspace_hold_reason"].is_null());

    drop(env);
    srv.abort();
}
