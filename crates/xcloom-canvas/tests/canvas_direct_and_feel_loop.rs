use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use serde_json::{json, Value};
use std::fs;
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
use std::path::Path;
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
use std::process::Command;
use tempfile::TempDir;
use tower::ServiceExt;
#[cfg(feature = "studio-ui")]
use xcloom_canvas::CANVAS_INDEX_HTML;
use xcloom_canvas::{
    build_canvas_router, detect_direct_macos_eligibility, CanvasDirectEligibility,
    CanvasServerState,
};
use xcloom_feel::{
    FeelAuditReport, HitchReport, MetricState, ScrollAnchorSample, ScrollViewFrameSnapshot,
};

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn init_git_repo(dir: &Path) {
    let status = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "core.fsync=none", "init", "-q", "-b", "main"])
        .status()
        .expect("git init");
    assert!(status.success());
    let cfg_path = dir.join(".git/config");
    if let Ok(mut cfg) = fs::read_to_string(&cfg_path) {
        cfg.push_str(
            "\n[core]\n\tfsync = none\n\tfsmonitor = false\n[gc]\n\tauto = 0\n[commit]\n\tgpgsign = false\n",
        );
        let _ = fs::write(&cfg_path, cfg);
    }
    let status = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "core.fsync=none", "add", "-A"])
        .status()
        .expect("git add");
    assert!(status.success());
    let status = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "core.fsync=none",
            "-c",
            "gc.auto=0",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "initial",
        ])
        .status()
        .expect("git commit");
    assert!(status.success());
}

async fn send_json(
    app: &axum::Router,
    token: &str,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("host", "127.0.0.1:7878")
        .header("x-xcloom-token", token);
    let req_body = if let Some(val) = body {
        builder = builder.header("content-type", "application/json");
        Body::from(serde_json::to_vec(&val).unwrap())
    } else {
        Body::empty()
    };
    let resp = app
        .clone()
        .oneshot(builder.body(req_body).unwrap())
        .await
        .expect("router oneshot");
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 16 * 1024 * 1024)
        .await
        .expect("read body");
    let parsed: Value = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
    (status, parsed)
}

fn make_scroll_snap(
    ts_ms: f64,
    offset_y: f64,
    content_height: f64,
    anchor_y: f64,
    dragging: bool,
) -> ScrollViewFrameSnapshot {
    ScrollViewFrameSnapshot {
        scroll_view_id: 0x1001,
        label: "FeedScrollView".to_string(),
        frame_timestamp_ms: ts_ms,
        content_offset_x: 0.0,
        content_offset_y: offset_y,
        content_size_width: 393.0,
        content_size_height: content_height,
        adjusted_inset_top: 0.0,
        adjusted_inset_bottom: 0.0,
        is_tracking: dragging,
        is_dragging: dragging,
        is_decelerating: false,
        has_active_animation: false,
        visible_anchors: vec![ScrollAnchorSample {
            anchor_id: 42,
            content_origin_y: anchor_y,
        }],
    }
}

#[test]
fn direct_eligibility_keeps_bare_swift_and_uxdemo_empty_xcodeproj_on_standalone_swiftc() {
    let tmp = TempDir::new().unwrap();
    let bare = tmp.path().join("bare-swift");
    fs::create_dir_all(bare.join("Sources")).unwrap();
    fs::write(
        bare.join("Sources/Home.swift"),
        "import Foundation\npublic struct Home {}\n",
    )
    .unwrap();
    let node_work = tmp.path().join("node-bare/direct-build");

    assert!(
        matches!(
            detect_direct_macos_eligibility(&bare, &node_work, &bare, None, None),
            CanvasDirectEligibility::Ineligible { .. }
        ),
        "bare single-file Swift directory must stay on standalone swiftc"
    );

    // Exact UxDemo layout from tests/test_xcloom.sh (scheme dir only, no project.pbxproj).
    let uxdemo = tmp.path().join("UxDemo");
    fs::create_dir_all(uxdemo.join("Sources")).unwrap();
    fs::create_dir_all(uxdemo.join("UxDemo.xcodeproj/xcshareddata/xcschemes")).unwrap();
    fs::write(
        uxdemo.join("UxDemo.xcodeproj/xcshareddata/xcschemes/UxDemo.xcscheme"),
        "<Scheme/>\n",
    )
    .unwrap();
    fs::write(
        uxdemo.join("Sources/HomeScreen.swift"),
        "import Foundation\npublic struct HomeBanner {}\n",
    )
    .unwrap();

    assert!(
        matches!(
            detect_direct_macos_eligibility(&uxdemo, &node_work, &uxdemo, None, None),
            CanvasDirectEligibility::Ineligible { .. }
        ),
        "UxDemo without project.pbxproj must stay on standalone swiftc"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn direct_eligibility_detects_real_xcodegen_project_yml_on_macos() {
    // The fixture must build on the Direct engine whichever Xcode the host has.
    xcloom_direct::product_spec::live::test_specs::assume_matched();
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("DirectApp");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(
        repo.join("Sources/AppMain.swift"),
        "import Foundation\n@main struct AppMain { static func main() {} }\n",
    )
    .unwrap();
    fs::write(
        repo.join("project.yml"),
        r#"name: DirectApp
options:
  bundleIdPrefix: com.xcloom.test
targets:
  DirectApp:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources:
      - path: Sources
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.xcloom.test.directapp
        GENERATE_INFOPLIST_FILE: YES
"#,
    )
    .unwrap();

    let node_work = tmp.path().join("node-direct/direct-build");
    let verdict = detect_direct_macos_eligibility(&repo, &node_work, &repo, None, None);
    assert!(
        matches!(verdict, CanvasDirectEligibility::Eligible { .. }),
        "expected Eligible for valid project.yml, got {verdict:?}"
    );
}

#[tokio::test]
async fn feel_gate_http_routes_evaluate_scroll_jumps_hitches_and_gate_promotion() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("FeelLoopRepo");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(
        repo.join("Sources/FeedView.swift"),
        "import Foundation\npublic let feedTitle = \"baseline\"\n",
    )
    .unwrap();

    let state = CanvasServerState::from_repo(&repo, Some("Baseline")).unwrap();
    let token = state.session_token().to_string();
    let app = build_canvas_router(state);

    // Fork two competing variants: one smooth, one jumpy.
    let (st, smooth_val) = send_json(
        &app,
        &token,
        Method::POST,
        "/api/canvas/nodes/root/fork",
        Some(json!({ "label": "Smooth Feed", "axis": "variant" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let smooth_id = smooth_val["id"].as_str().unwrap().to_string();

    let (st, jumpy_val) = send_json(
        &app,
        &token,
        Method::POST,
        "/api/canvas/nodes/root/fork",
        Some(json!({ "label": "Jumpy Feed", "axis": "variant" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let jumpy_id = jumpy_val["id"].as_str().unwrap().to_string();

    // Edit both branches (without compiling) so promotion has a real diff to apply.
    let (st, _) = send_json(
        &app,
        &token,
        Method::POST,
        &format!("/api/canvas/nodes/{smooth_id}/patch"),
        Some(json!({
            "path": "Sources/FeedView.swift",
            "content": "import Foundation\npublic let feedTitle = \"smooth-winner\"\n",
            "auto_compile": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = send_json(
        &app,
        &token,
        Method::POST,
        &format!("/api/canvas/nodes/{jumpy_id}/patch"),
        Some(json!({
            "path": "Sources/FeedView.swift",
            "content": "import Foundation\npublic let feedTitle = \"jumpy-broken\"\n",
            "auto_compile": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 1. Before evaluation, GET /feel (both canonical and /api alias) returns feel: null.
    let (st, before_feel) = send_json(
        &app,
        &token,
        Method::GET,
        &format!("/api/canvas/nodes/{smooth_id}/feel"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(before_feel["feel"].is_null());

    let (st, alias_feel) = send_json(
        &app,
        &token,
        Method::GET,
        &format!("/api/nodes/{smooth_id}/feel"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(alias_feel["feel"].is_null());

    // 2. Empty payload must fail closed (400 Bad Request, never fabricate PASS).
    let (st, _) = send_json(
        &app,
        &token,
        Method::POST,
        &format!("/api/canvas/nodes/{smooth_id}/feel"),
        Some(json!({})),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 3. Promoting with require_feel_pass=true before evaluation must be rejected (422).
    let (st, reject_untested) = send_json(
        &app,
        &token,
        Method::POST,
        &format!("/api/canvas/nodes/{smooth_id}/promote"),
        Some(json!({ "apply_to_root": true, "require_feel_pass": true })),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        reject_untested["error"]
            .as_str()
            .unwrap_or("")
            .contains("FEEL_GATE_UNAVAILABLE"),
        "unexpected rejection body: {reject_untested}"
    );

    // 4. Evaluate jumpy branch with a deliberate +96pt uncompensated content insert -> FAIL!
    let jumpy_samples = vec![
        make_scroll_snap(1000.0, 200.0, 1200.0, 300.0, false),
        make_scroll_snap(1016.6, 200.0, 1296.0, 396.0, false),
    ];
    let (st, jumpy_eval) = send_json(
        &app,
        &token,
        Method::POST,
        &format!("/api/canvas/nodes/{jumpy_id}/feel"),
        Some(json!({
            "scroll_samples": jumpy_samples,
            "frame_durations_ms": [6.5, 7.1, 7.4],
            "budget_mode": "120hz"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "body: {jumpy_eval}");
    assert_eq!(jumpy_eval["feel"]["passed"], false);
    assert_eq!(jumpy_eval["feel"]["scroll_jumps_count"], 1);
    assert!((jumpy_eval["feel"]["max_scroll_jump_pt"].as_f64().unwrap() - 96.0).abs() < 0.01);
    assert_eq!(jumpy_eval["node"]["telemetry"]["health"], "hitch");
    assert!(!jumpy_eval["feel"]["evaluated_at"]
        .as_str()
        .unwrap()
        .is_empty());

    // Promoting the jumpy branch with require_feel_pass=true MUST be rejected and NOT modify root!
    let (st, reject_jumpy) = send_json(
        &app,
        &token,
        Method::POST,
        &format!("/api/canvas/nodes/{jumpy_id}/promote"),
        Some(json!({ "apply_to_root": true, "require_feel_pass": true })),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        reject_jumpy["error"]
            .as_str()
            .unwrap_or("")
            .contains("FEEL_GATE_FAILED"),
        "unexpected rejection body: {reject_jumpy}"
    );
    let root_src = fs::read_to_string(repo.join("Sources/FeedView.swift")).unwrap();
    assert!(
        root_src.contains("baseline"),
        "rejected jumpy branch must never modify repo_root"
    );

    // 5. Evaluate smooth branch via `/api/nodes/:id/feel` alias -> PASS!
    let smooth_samples = vec![
        make_scroll_snap(2000.0, 100.0, 1200.0, 300.0, true),
        make_scroll_snap(2016.6, 112.0, 1200.0, 300.0, true),
        make_scroll_snap(2033.2, 124.0, 1200.0, 300.0, true),
    ];
    let (st, smooth_eval) = send_json(
        &app,
        &token,
        Method::POST,
        &format!("/api/nodes/{smooth_id}/feel"),
        Some(json!({
            "scroll_samples": smooth_samples,
            "frame_durations_ms": [6.1, 6.8, 7.2, 7.4, 7.9],
            "budget_mode": "120hz"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "body: {smooth_eval}");
    assert_eq!(smooth_eval["feel"]["passed"], true);
    assert_eq!(smooth_eval["feel"]["scroll_jumps_count"], 0);
    assert!((smooth_eval["feel"]["p99_frame_ms"].as_f64().unwrap() - 7.9).abs() < 0.01);
    assert!((smooth_eval["feel"]["hitch_time_ratio"].as_f64().unwrap() - 0.0).abs() < 1e-6);

    // Verify GET /feel persists the full summary & evaluation.
    let (st, fetched) = send_json(
        &app,
        &token,
        Method::GET,
        &format!("/api/canvas/nodes/{smooth_id}/feel"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(fetched["feel"]["passed"], true);
    assert_eq!(fetched["scroll_samples_processed"], 3);
    assert_eq!(fetched["frame_samples_processed"], 5);

    // 6. Promoting the passing smooth branch with require_feel_pass=true MUST succeed!
    let (st, promoted) = send_json(
        &app,
        &token,
        Method::POST,
        &format!("/api/canvas/nodes/{smooth_id}/promote"),
        Some(json!({ "apply_to_root": true, "require_feel_pass": true })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "body: {promoted}");
    assert_eq!(promoted["applied_to_root"], true);
    let updated_root = fs::read_to_string(repo.join("Sources/FeedView.swift")).unwrap();
    assert!(updated_root.contains("smooth-winner"));

    // 7. Editing code on a previously passing node invalidates stale feel so untested edits fail gate.
    let (st, patched) = send_json(
        &app,
        &token,
        Method::POST,
        &format!("/api/canvas/nodes/{smooth_id}/patch"),
        Some(json!({
            "path": "Sources/FeedView.swift",
            "content": "import Foundation\npublic let feedTitle = \"unverified-edit\"\n",
            "auto_compile": false
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(patched["node"]["feel"].is_null());

    let (st, _) = send_json(
        &app,
        &token,
        Method::POST,
        &format!("/api/canvas/nodes/{smooth_id}/promote"),
        Some(json!({ "apply_to_root": false, "require_feel_pass": true })),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn feel_gate_evaluates_probe_jsonl_hitches_and_blocks_unverified_reports() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("ProbeFeelRepo");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(repo.join("Sources/Main.swift"), "public let x = 1\n").unwrap();

    let state = CanvasServerState::from_repo(&repo, Some("Probe")).unwrap();
    let token = state.session_token().to_string();
    let app = build_canvas_router(state);

    // Hitching probe session (24.5ms main-thread stall on 120Hz 8.33ms budget).
    let hitch_jsonl = [
        r#"{"event":"probe_init","ts_ms":1000.0,"pid":4242,"hitch_budget_ms":8.33,"idle_settle_ms":500.0,"body_counter_state":"unavailable","discovered_body_symbols":0,"scanned_user_images":1,"skipped_shared_cache_images":100,"mach_arch":"arm64","observer_active":true,"watcher_active":true,"runloop_iterations":120,"scroll_hook_calls":0,"interaction_hook_calls":0}"#,
        r#"{"event":"hitch","ts_ms":1250.0,"code":"MAIN_THREAD_HITCH","duration_ms":24.5,"budget_ms":8.33,"sample_overhead_us":18.0,"frames":[{"address":"0x1000","symbol":"_$s4Demo8FeedViewV4bodyQrvg","image":"Demo"}]}"#,
        r#"{"event":"probe_summary","ts_ms":2000.0,"total_hitches":1,"max_hitch_ms":24.5,"body_counter_state":"unavailable","body_counter_reason":"not enabled","total_body_evals":0,"discovered_body_symbols":0,"dead_tap_count":0,"idle_spin_count":0,"idle_quiescence_checked":true,"idle_quiescent":true,"observer_active":true,"watcher_active":true,"runloop_iterations":120,"scroll_hook_calls":0,"interaction_hook_calls":0}"#,
    ]
    .join("\n");

    let (st, hitch_resp) = send_json(
        &app,
        &token,
        Method::POST,
        "/api/canvas/nodes/root/feel",
        Some(json!({ "probe_jsonl": hitch_jsonl, "budget_mode": "120hz" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "body: {hitch_resp}");
    assert_eq!(hitch_resp["feel"]["passed"], false);
    assert_eq!(hitch_resp["feel"]["hitch_count"], 1);
    assert!((hitch_resp["feel"]["max_hitch_ms"].as_f64().unwrap() - 24.5).abs() < 0.01);
    assert!((hitch_resp["feel"]["p99_frame_ms"].as_f64().unwrap() - 24.5).abs() < 0.01);
    assert!(hitch_resp["feel"]["hitch_time_ratio"].as_f64().unwrap() > 0.01);

    // Clean probe session (0 hitches, 0 scroll jumps, idle quiescent).
    let clean_jsonl = [
        r#"{"event":"probe_init","ts_ms":3000.0,"pid":4242,"hitch_budget_ms":8.33,"idle_settle_ms":500.0,"body_counter_state":"unavailable","discovered_body_symbols":0,"scanned_user_images":1,"skipped_shared_cache_images":100,"mach_arch":"arm64","observer_active":true,"watcher_active":true,"runloop_iterations":120,"scroll_hook_calls":10,"interaction_hook_calls":0}"#,
        r#"{"event":"probe_summary","ts_ms":4000.0,"total_hitches":0,"max_hitch_ms":0.0,"body_counter_state":"unavailable","body_counter_reason":"not enabled","total_body_evals":0,"discovered_body_symbols":0,"dead_tap_count":0,"idle_spin_count":0,"idle_quiescence_checked":true,"idle_quiescent":true,"observer_active":true,"watcher_active":true,"runloop_iterations":120,"scroll_hook_calls":10,"interaction_hook_calls":0}"#,
    ]
    .join("\n");

    let (st, clean_resp) = send_json(
        &app,
        &token,
        Method::POST,
        "/api/canvas/nodes/root/feel",
        Some(json!({ "probe_jsonl": clean_jsonl, "budget_mode": "120hz" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "body: {clean_resp}");
    assert_eq!(clean_resp["feel"]["passed"], true);
    assert_eq!(clean_resp["feel"]["hitch_count"], 0);
    assert_eq!(clean_resp["feel"]["scroll_jumps_count"], 0);
    assert!((clean_resp["feel"]["hitch_time_ratio"].as_f64().unwrap() - 0.0).abs() < 1e-6);

    // Forged FeelAuditReport with Measured hitches but Unavailable probe_metadata MUST fail!
    let mut forged = FeelAuditReport::unavailable("forged");
    forged.hitches = MetricState::measured(HitchReport {
        budget_ms: 8.33,
        max_hitch_ms: 0.0,
        hitches: Vec::new(),
        hitches_truncated: false,
        hitches_dropped: 0,
        ring_dropped: 0,
    });
    let (st, forged_resp) = send_json(
        &app,
        &token,
        Method::POST,
        "/api/canvas/nodes/root/feel",
        Some(json!({ "report": forged })),
    )
    .await;
    // Either 400 (0 verified domains) or 200 with passed=false; never passed=true!
    assert!(
        st == StatusCode::BAD_REQUEST || forged_resp["feel"]["passed"] == false,
        "unverified probe report must never pass: status={st} body={forged_resp}"
    );
}

#[cfg(feature = "studio-ui")]
#[test]
fn embedded_studio_ui_includes_feel_badges_and_promotion_gate() {
    assert!(
        CANVAS_INDEX_HTML.contains("Feel PASS"),
        "rebuilt ui/dist/index.html must contain Feel PASS badge"
    );
    assert!(
        CANVAS_INDEX_HTML.contains("Require Feel PASS"),
        "rebuilt ui/dist/index.html must contain Require Feel PASS promotion toggle"
    );
    assert!(
        CANVAS_INDEX_HTML.contains("require_feel_pass"),
        "rebuilt ui/dist/index.html must send require_feel_pass on promotion"
    );
    assert!(
        CANVAS_INDEX_HTML.contains("feel-gate-pill"),
        "rebuilt ui/dist/index.html must include feel-gate-pill styling"
    );
}

/// Real macOS T1 oracle: builds a multi-file XcodeGen iOS app through Canvas's unified Direct
/// Build Engine (`POST /api/canvas/nodes/:id/build`), forks a CoW variant worktree and verifies
/// cross-worktree Direct CAS hits, then hot-patches a single edited Swift file via
/// `POST /api/canvas/nodes/:id/patch` (`build_direct_hot_dylib`) and verifies `codesign --strict`
/// on both `.app` and `.dylib` plus non-destructive syntax-error diagnostics.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[tokio::test]
async fn canvas_direct_macos_variant_build_and_hot_patch_dylib_oracle() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("CanvasDirectOracleApp");
    fs::create_dir_all(repo.join("Sources")).unwrap();

    fs::write(
        repo.join("Sources/ThemeTokens.swift"),
        r#"import Foundation

public struct ThemePalette {
    public static let accentName = "cobalt"
    public static func greeting(tag: String) -> String {
        return "theme-\(accentName)-\(tag)"
    }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("Sources/HeroCard.swift"),
        r#"import Foundation

public struct HeroCard {
    public init() {}
    public func headline() -> String {
        return ThemePalette.greeting(tag: "v1-baseline")
    }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("Sources/AppMain.swift"),
        r#"import UIKit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?
    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
    ) -> Bool {
        _ = HeroCard().headline()
        return true
    }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("project.yml"),
        r#"name: CanvasDirectOracleApp
options:
  bundleIdPrefix: com.xcloom.canvasoracle
targets:
  CanvasDirectOracleApp:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources:
      - path: Sources
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.xcloom.canvasoracle.app
        GENERATE_INFOPLIST_FILE: YES
"#,
    )
    .unwrap();
    init_git_repo(&repo);

    let state = CanvasServerState::from_repo(&repo, Some("Root App")).unwrap();
    let token = state.session_token().to_string();
    let app = build_canvas_router(state);

    // 1. Build root via Direct Build Engine.
    let (st, root_build) = send_json(
        &app,
        &token,
        Method::POST,
        "/api/canvas/nodes/root/build",
        Some(json!({ "platform": "ios-simulator" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "root direct build failed: {root_build}");
    assert_eq!(root_build["engine"], "direct");
    let root_app = root_build["build"]["app_path"].as_str().unwrap();
    assert!(Path::new(root_app).is_dir());
    let cs = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict", root_app])
        .output()
        .unwrap();
    assert!(
        cs.status.success(),
        "root .app codesign failed: {}",
        String::from_utf8_lossy(&cs.stderr)
    );

    // 2. Fork a variant worktree and build it -> MUST hit shared `<canvas_dir>/direct-cas`!
    let (st, fork_val) = send_json(
        &app,
        &token,
        Method::POST,
        "/api/canvas/nodes/root/fork",
        Some(json!({ "label": "Hero Variant", "axis": "variant" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let var_id = fork_val["id"].as_str().unwrap().to_string();

    let (st, var_build) = send_json(
        &app,
        &token,
        Method::POST,
        &format!("/api/nodes/{var_id}/build"),
        Some(json!({ "platform": "ios-simulator" })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "variant direct build failed: {var_build}"
    );
    assert_eq!(var_build["engine"], "direct");
    assert!(
        var_build["build"]["cas_hits"].as_u64().unwrap_or(0) > 0,
        "forked variant build must reuse shared canvas direct-cas: {var_build}"
    );
    let var_app = var_build["build"]["app_path"].as_str().unwrap();
    let cs_var = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict", var_app])
        .output()
        .unwrap();
    assert!(cs_var.status.success());

    // 3. Hot-patch HeroCard.swift (cross-file module reference to ThemePalette!) via `direct_hot`.
    let (st, patch_ok) = send_json(
        &app,
        &token,
        Method::POST,
        &format!("/api/canvas/nodes/{var_id}/patch"),
        Some(json!({
            "path": "Sources/HeroCard.swift",
            "content": "import Foundation\n\npublic struct HeroCard {\n    public init() {}\n    public func headline() -> String {\n        return ThemePalette.greeting(tag: \"v2-canvas-direct-hot-marker\")\n    }\n}\n",
            "auto_compile": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "direct hot patch failed: {patch_ok}");
    assert_eq!(patch_ok["ok"], true);
    assert_eq!(patch_ok["compiled"], true);
    assert_eq!(patch_ok["compile_engine"], "direct_hot");
    let dylib = patch_ok["dylib_path"].as_str().unwrap();
    assert!(Path::new(dylib).is_file());
    let cs_dylib = Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict", dylib])
        .output()
        .unwrap();
    assert!(
        cs_dylib.status.success(),
        "direct hot .dylib codesign failed: {}",
        String::from_utf8_lossy(&cs_dylib.stderr)
    );
    let raw_dylib = fs::read(dylib).unwrap();
    assert!(
        raw_dylib
            .windows(b"v2-canvas-direct-hot-marker".len())
            .any(|w| w == b"v2-canvas-direct-hot-marker"),
        "hot .dylib must contain the updated Swift string payload"
    );

    // 4. Inject a Swift compile error -> non-destructive compile_error with structured diagnostics!
    let (st, patch_err) = send_json(
        &app,
        &token,
        Method::POST,
        &format!("/api/canvas/nodes/{var_id}/patch"),
        Some(json!({
            "path": "Sources/HeroCard.swift",
            "content": "import Foundation\npublic struct HeroCard { func broken() -> Int { return \"not-an-int\" } }\n",
            "auto_compile": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(patch_err["ok"], false);
    assert_eq!(patch_err["compiled"], false);
    assert_eq!(patch_err["compile_engine"], "direct_hot");
    assert_eq!(patch_err["node"]["status"], "compile_error");
    assert!(
        !patch_err["diagnostics"].as_array().unwrap().is_empty(),
        "expected structured Swift compiler diagnostics on syntax/type error"
    );

    // 5. Fork a fresh variant WITHOUT calling POST /build first: POST /patch auto-bootstraps
    //    via shared direct-cas and emits a signed direct_hot .dylib in one step.
    let (st, fork2_val) = send_json(
        &app,
        &token,
        Method::POST,
        "/api/canvas/nodes/root/fork",
        Some(json!({ "label": "Auto-Bootstrap Variant", "axis": "variant" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let var2_id = fork2_val["id"].as_str().unwrap().to_string();

    let (st, patch_auto) = send_json(
        &app,
        &token,
        Method::POST,
        &format!("/api/canvas/nodes/{var2_id}/patch"),
        Some(json!({
            "path": "Sources/HeroCard.swift",
            "content": "import Foundation\n\npublic struct HeroCard {\n    public init() {}\n    public func headline() -> String {\n        return ThemePalette.greeting(tag: \"v3-auto-bootstrap-direct-hot\")\n    }\n}\n",
            "auto_compile": true
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "auto-bootstrap direct patch failed: {patch_auto}"
    );
    assert_eq!(patch_auto["ok"], true);
    assert_eq!(patch_auto["compiled"], true);
    assert_eq!(patch_auto["compile_engine"], "direct_hot");
    let dylib2 = patch_auto["dylib_path"].as_str().unwrap();
    let cs_dylib2 = Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict", dylib2])
        .output()
        .unwrap();
    assert!(cs_dylib2.status.success());
}
