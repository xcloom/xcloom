use super::http::{read_file_nofollow_bounded, EngineError};
use super::*;
use crate::server::{build_canvas_router, SESSION_TOKEN_HEADER};
#[cfg(feature = "studio-ui")]
use crate::web_ui::CANVAS_INDEX_HTML;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use axum::body::Body;
use axum::http::Request;
use axum::http::StatusCode;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use tempfile::TempDir;
use tower::ServiceExt;
use xcloom_feel::{analyze_frame_sequence, RgbaFrame as FeelRgbaFrame};
use xcloom_repro::{
    ExchangeBody, KeychainShadowEntry, KeychainShadowManifest, NetworkExchange,
    ReproCapsulePayload, UiBreadcrumb, VirtualClockSpec, XCLR_MAGIC, XCLR_VERSION,
};

fn make_solid_png_bytes(width: u32, height: u32, rgba: [u8; 4]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, width, height);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().unwrap();
        let pixels = (width as usize) * (height as usize);
        let mut data = Vec::with_capacity(pixels * 4);
        for _ in 0..pixels {
            data.extend_from_slice(&rgba);
        }
        writer.write_image_data(&data).unwrap();
    }
    out
}

fn make_header_only_oversized_png(width: u32, height: u32) -> Vec<u8> {
    // Valid PNG signature + IHDR chunk claiming huge dimensions + IEND, tiny on disk.
    let mut out = Vec::new();
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
    write_png_chunk(&mut out, b"IHDR", &ihdr);
    write_png_chunk(&mut out, b"IEND", &[]);
    out
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let mut crc: u32 = 0xffff_ffff;
    for &b in chunk_type.iter().chain(data.iter()) {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    out.extend_from_slice(&(!crc).to_be_bytes());
}

fn setup_state() -> (TempDir, CanvasServerState, Router, String) {
    let td = TempDir::new().unwrap();
    fs::write(
        td.path().join("Package.swift"),
        "// swift-tools-version: 5.9\n",
    )
    .unwrap();
    let state = CanvasServerState::from_repo(td.path(), Some("Root")).unwrap();
    let token = state.session_token().to_string();
    let router = build_canvas_router(state.clone());
    (td, state, router, token)
}

async fn post_json(
    router: &Router,
    uri: &str,
    token: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("host", "127.0.0.1:7878")
        .header("content-type", "application/json");
    if let Some(tok) = token {
        builder = builder.header(SESSION_TOKEN_HEADER, tok);
    }
    let req = builder
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    let val: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}));
    (status, val)
}

#[tokio::test]
async fn engine_routes_require_session_token_401_and_reject_path_traversal() {
    let (_td, _state, router, token) = setup_state();

    let all_routes = [
        ("/api/engines/branches/classify", json!({ "diffs": [] })),
        ("/api/engines/branches/sandbox/init", json!({})),
        (
            "/api/engines/branches/sandbox/switch",
            json!({ "branch_id": "main" }),
        ),
        (
            "/api/engines/branches/sandbox/reset",
            json!({ "branch_id": "main" }),
        ),
        ("/api/engines/feel/audit", json!({})),
        ("/api/engines/sandbox/board", json!({})),
        (
            "/api/engines/repro/inspect",
            json!({ "capsule_path_rel": "a.xclr", "org_key_hex": "00".repeat(32) }),
        ),
    ];

    // Missing token AND wrong token must return 401 on all 7 routes.
    for (uri, payload) in &all_routes {
        let (status_none, _) = post_json(&router, uri, None, payload.clone()).await;
        assert_eq!(
            status_none,
            StatusCode::UNAUTHORIZED,
            "missing token must return 401 for {uri}"
        );

        let (status_bad, _) = post_json(&router, uri, Some("wrong-token"), payload.clone()).await;
        assert_eq!(
            status_bad,
            StatusCode::UNAUTHORIZED,
            "wrong token must return 401 for {uri}"
        );
    }

    // Path traversal rejected across file-accepting routes.
    let (st, _) = post_json(
        &router,
        "/api/engines/branches/sandbox/init",
        Some(&token),
        json!({ "seed_source_rel": "../outside" }),
    )
    .await;
    assert!(matches!(
        st,
        StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN
    ));

    let (st, _) = post_json(
        &router,
        "/api/engines/branches/sandbox/switch",
        Some(&token),
        json!({ "branch_id": "../escape" }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _) = post_json(
        &router,
        "/api/engines/feel/audit",
        Some(&token),
        json!({ "frames_dir_rel": "../../etc" }),
    )
    .await;
    assert!(matches!(
        st,
        StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN
    ));

    let (st, _) = post_json(
        &router,
        "/api/engines/sandbox/board",
        Some(&token),
        json!({ "main_app_rel": "../secret.png" }),
    )
    .await;
    assert!(matches!(
        st,
        StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN
    ));

    let (st, _) = post_json(
        &router,
        "/api/engines/repro/inspect",
        Some(&token),
        json!({ "capsule_path_rel": "../secret.xclr", "org_key_hex": "11".repeat(32) }),
    )
    .await;
    assert!(matches!(
        st,
        StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN
    ));
}

#[tokio::test]
async fn item4_atomic_sandbox_init_preserves_internal_symlinks_and_keeps_old_seed_on_failure() {
    let (td, _state, router, token) = setup_state();

    // Build a valid seed containing an internal relative symlink (like Framework Versions/Current).
    let seed_v1 = td.path().join("SeedV1");
    fs::create_dir_all(seed_v1.join("Demo.framework/Versions/A")).unwrap();
    fs::write(seed_v1.join("db.sqlite"), b"seed-v1-data").unwrap();
    fs::write(seed_v1.join("Demo.framework/Versions/A/Demo"), b"binary-v1").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("A", seed_v1.join("Demo.framework/Versions/Current")).unwrap();

    let (st, body) = post_json(
        &router,
        "/api/engines/branches/sandbox/init",
        Some(&token),
        json!({ "seed_source_rel": "SeedV1" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "valid seed init failed: {body}");
    assert_eq!(body["seed_initialized"], json!(true));
    #[cfg(unix)]
    assert_eq!(body["symlinks_preserved"], json!(1));

    // Switch to branch-a and verify internal symlink + data were cloned.
    let (st, sw) = post_json(
        &router,
        "/api/engines/branches/sandbox/switch",
        Some(&token),
        json!({ "branch_id": "branch-a" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "switch failed: {sw}");
    let branch_a_dir = td
        .path()
        .join(".xcloom/canvas/branch-sandboxes/branches/branch-a");
    assert_eq!(
        fs::read(branch_a_dir.join("db.sqlite")).unwrap(),
        b"seed-v1-data"
    );
    #[cfg(unix)]
    {
        let link = branch_a_dir.join("Demo.framework/Versions/Current");
        assert!(fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read_link(&link).unwrap(), PathBuf::from("A"));
    }

    // Now build a second seed that contains an escaping symlink midway through!
    let outside = TempDir::new().unwrap();
    let outside_secret = outside.path().join("outside.txt");
    fs::write(&outside_secret, b"outside-secret").unwrap();

    let seed_bad = td.path().join("SeedBad");
    fs::create_dir_all(&seed_bad).unwrap();
    fs::write(seed_bad.join("00-first.txt"), b"partial-new-data").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_secret, seed_bad.join("zz-escape")).unwrap();

    #[cfg(unix)]
    {
        let (st_bad, err_body) = post_json(
            &router,
            "/api/engines/branches/sandbox/init",
            Some(&token),
            json!({ "seed_source_rel": "SeedBad" }),
        )
        .await;
        assert_eq!(
            st_bad,
            StatusCode::FORBIDDEN,
            "escaping symlink must fail with 403: {err_body}"
        );

        // Also test a relative escaping symlink (`../../../outside`).
        let seed_rel_bad = td.path().join("SeedRelBad");
        fs::create_dir_all(&seed_rel_bad).unwrap();
        std::os::unix::fs::symlink("../../../../etc/hosts", seed_rel_bad.join("escape-rel"))
            .unwrap();
        let (st_rel, _) = post_json(
            &router,
            "/api/engines/branches/sandbox/init",
            Some(&token),
            json!({ "seed_source_rel": "SeedRelBad" }),
        )
        .await;
        assert_eq!(st_rel, StatusCode::FORBIDDEN);

        // CRITICAL #4 invariant: the previous SeedV1 sandbox MUST still be 100% intact!
        let seed_live = td.path().join(".xcloom/canvas/branch-sandboxes/seed");
        assert_eq!(
            fs::read(seed_live.join("db.sqlite")).unwrap(),
            b"seed-v1-data"
        );
        assert!(!seed_live.join("00-first.txt").exists());

        // Switching to a brand-new branch-b must clone the intact SeedV1!
        let (st_b, _) = post_json(
            &router,
            "/api/engines/branches/sandbox/switch",
            Some(&token),
            json!({ "branch_id": "branch-b" }),
        )
        .await;
        assert_eq!(st_b, StatusCode::OK);
        let branch_b_dir = td
            .path()
            .join(".xcloom/canvas/branch-sandboxes/branches/branch-b");
        assert_eq!(
            fs::read(branch_b_dir.join("db.sqlite")).unwrap(),
            b"seed-v1-data"
        );
        assert!(branch_b_dir
            .join("Demo.framework/Versions/A/Demo")
            .is_file());
    }
}

#[tokio::test]
async fn item5_concurrent_sandbox_init_and_switch_are_serialized_without_partial_clones() {
    let (td, state, router, token) = setup_state();
    let canvas_dir = state.workspace().lock().await.canvas_dir().to_path_buf();

    // Populate two distinct multi-file seeds so any interleaving would yield a partial/mixed tree.
    let seed_a = td.path().join("SeedA");
    let seed_b = td.path().join("SeedB");
    fs::create_dir_all(&seed_a).unwrap();
    fs::create_dir_all(&seed_b).unwrap();
    for i in 0..40 {
        fs::write(seed_a.join(format!("f{i:02}.bin")), format!("A-{i}")).unwrap();
        fs::write(seed_b.join(format!("f{i:02}.bin")), format!("B-{i}")).unwrap();
    }

    let (st, _) = post_json(
        &router,
        "/api/engines/branches/sandbox/init",
        Some(&token),
        json!({ "seed_source_rel": "SeedA" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Deterministic fault-injection check: pause `init(SeedB)` right before atomic swap,
    // launch concurrent `switch("branch-gated")`, and assert `switch` CANNOT enter while
    // `init` holds the per-canvas lock. Removing the mutex fails this 100% of the time.
    let gate = test_hooks::SandboxSyncGate::new();
    test_hooks::register_sandbox_gate(&canvas_dir, gate.clone());

    let init_router = router.clone();
    let init_token = token.clone();
    let init_handle = tokio::spawn(async move {
        post_json(
            &init_router,
            "/api/engines/branches/sandbox/init",
            Some(&init_token),
            json!({ "seed_source_rel": "SeedB" }),
        )
        .await
    });

    // Wait until `init` is strictly inside its critical section (staging done, swap pending).
    let gate_wait = gate.clone();
    tokio::task::spawn_blocking(move || gate_wait.wait_init_entered())
        .await
        .unwrap();

    let sw_router = router.clone();
    let sw_token = token.clone();
    let sw_handle = tokio::spawn(async move {
        post_json(
            &sw_router,
            "/api/engines/branches/sandbox/switch",
            Some(&sw_token),
            json!({ "branch_id": "branch-gated" }),
        )
        .await
    });

    // Yield across the runtime so an unserialized `switch` would immediately enter its blocking task.
    for _ in 0..64 {
        tokio::task::yield_now().await;
    }
    assert!(
        !gate.switch_entered.load(Ordering::SeqCst),
        "switch entered while init was still in flight (missing per-canvas sandbox lock)"
    );
    assert!(
        !sw_handle.is_finished(),
        "switch completed before in-flight init finished"
    );

    // Release `init` so it swaps SeedB into place and drops the lock; `switch` then runs.
    gate.release();
    let (st_init, _) = init_handle.await.unwrap();
    let (st_sw, _) = sw_handle.await.unwrap();
    test_hooks::clear_sandbox_gate(&canvas_dir);

    assert_eq!(st_init, StatusCode::OK);
    assert_eq!(st_sw, StatusCode::OK);
    assert!(gate.switch_entered.load(Ordering::SeqCst));

    // Because `switch` waited for `init(SeedB)`, `branch-gated` MUST hold 100% of SeedB.
    let gated_dir = td
        .path()
        .join(".xcloom/canvas/branch-sandboxes/branches/branch-gated");
    for i in 0..40 {
        assert_eq!(
            fs::read_to_string(gated_dir.join(format!("f{i:02}.bin"))).unwrap(),
            format!("B-{i}"),
            "branch-gated did not observe completed SeedB at f{i:02}.bin"
        );
    }

    // Also exercise un-gated concurrent init/switch/reset burst.
    let f_init = post_json(
        &router,
        "/api/engines/branches/sandbox/init",
        Some(&token),
        json!({ "seed_source_rel": "SeedA" }),
    );
    let f_sw1 = post_json(
        &router,
        "/api/engines/branches/sandbox/switch",
        Some(&token),
        json!({ "branch_id": "branch-1" }),
    );
    let f_sw2 = post_json(
        &router,
        "/api/engines/branches/sandbox/switch",
        Some(&token),
        json!({ "branch_id": "branch-2" }),
    );
    let f_rst = post_json(
        &router,
        "/api/engines/branches/sandbox/reset",
        Some(&token),
        json!({ "branch_id": "branch-1" }),
    );

    let ((st_i, _), (st_1, _), (st_2, _), (st_r, _)) = tokio::join!(f_init, f_sw1, f_sw2, f_rst);
    assert_eq!(st_i, StatusCode::OK);
    assert_eq!(st_1, StatusCode::OK);
    assert_eq!(st_2, StatusCode::OK);
    assert_eq!(st_r, StatusCode::OK);

    // Each branch sandbox must be a 100% consistent snapshot of either SeedA or SeedB (never partial/mixed).
    for branch in ["branch-1", "branch-2"] {
        let bdir = td
            .path()
            .join(".xcloom/canvas/branch-sandboxes/branches")
            .join(branch);
        let first = fs::read_to_string(bdir.join("f00.bin")).unwrap();
        let prefix = if first.starts_with("A-") { "A-" } else { "B-" };
        for i in 0..40 {
            let got = fs::read_to_string(bdir.join(format!("f{i:02}.bin"))).unwrap();
            assert_eq!(
                got,
                format!("{prefix}{i}"),
                "branch '{branch}' observed partial/mixed seed at file f{i:02}.bin"
            );
        }
    }
}

#[tokio::test]
async fn item6_feel_audit_enforces_frame_and_dimension_limits_413_and_streams_accurately() {
    let (td, _state, router, token) = setup_state();

    // 1. Oversized frame count (> MAX_FEEL_AUDIT_FRAMES) returns 413.
    let too_many: Vec<String> = (0..=MAX_FEEL_AUDIT_FRAMES)
        .map(|i| format!("frames/f{i:04}.png"))
        .collect();
    let (st_count, _) = post_json(
        &router,
        "/api/engines/feel/audit",
        Some(&token),
        json!({ "frame_paths_rel": too_many }),
    )
    .await;
    assert_eq!(st_count, StatusCode::PAYLOAD_TOO_LARGE);

    // 2. Oversized PNG dimensions (8000x8000 = 64M pixels) rejected from IHDR with 413 (zero OOM).
    let huge_dir = td.path().join("huge_frames");
    fs::create_dir_all(&huge_dir).unwrap();
    fs::write(
        huge_dir.join("000.png"),
        make_header_only_oversized_png(8000, 8000),
    )
    .unwrap();
    let (st_dim, _) = post_json(
        &router,
        "/api/engines/feel/audit",
        Some(&token),
        json!({ "frames_dir_rel": "huge_frames" }),
    )
    .await;
    assert_eq!(st_dim, StatusCode::PAYLOAD_TOO_LARGE);

    // 3. Honest Unavailable when no probe/frames supplied (never fabricated metrics).
    let (st_empty, empty_body) =
        post_json(&router, "/api/engines/feel/audit", Some(&token), json!({})).await;
    assert_eq!(st_empty, StatusCode::OK);
    assert_eq!(
        empty_body["report"]["hitches"]["state"],
        json!("unavailable")
    );
    assert_eq!(
        empty_body["report"]["visual_stability"]["state"],
        json!("unavailable")
    );
    assert_eq!(empty_body["evaluation"]["passed"], json!(false));

    // 4. Real 1-frame bright flash + smooth transition + 2-frame dark flash via streaming window.
    let frames_dir = td.path().join("flash_frames");
    fs::create_dir_all(&frames_dir).unwrap();
    let seq = [
        [20, 20, 20, 255],    // 0: baseline dark
        [250, 250, 250, 255], // 1: 1-frame bright flash
        [22, 22, 22, 255],    // 2: revert to dark
        [95, 95, 95, 255],    // 3: smooth fade step 1
        [168, 168, 168, 255], // 4: smooth fade step 2
        [235, 235, 235, 255], // 5: baseline bright
        [10, 10, 10, 255],    // 6: 2-frame dark flash start
        [12, 12, 12, 255],    // 7: 2-frame dark flash end
        [230, 230, 230, 255], // 8: revert to bright
    ];
    for (i, rgba) in seq.iter().enumerate() {
        fs::write(
            frames_dir.join(format!("f{i:03}.png")),
            make_solid_png_bytes(16, 16, *rgba),
        )
        .unwrap();
    }
    let (st_ok, body) = post_json(
        &router,
        "/api/engines/feel/audit",
        Some(&token),
        json!({ "frames_dir_rel": "flash_frames" }),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "{body}");
    assert_eq!(body["frames_examined"], json!(9));
    assert_eq!(
        body["report"]["visual_stability"]["state"],
        json!("measured")
    );
    let flickers = body["report"]["visual_stability"]["value"]["flickers"]
        .as_array()
        .unwrap();
    assert_eq!(
        flickers.len(),
        2,
        "expected 1-frame + 2-frame flicker: {body}"
    );
    assert_eq!(flickers[0]["spike_start_frame"], json!(1));
    assert_eq!(flickers[0]["revert_frame"], json!(2));
    assert_eq!(flickers[0]["polarity"], json!("bright_flash"));
    assert_eq!(flickers[1]["spike_start_frame"], json!(6));
    assert_eq!(flickers[1]["spike_end_frame"], json!(7));
    assert_eq!(flickers[1]["revert_frame"], json!(8));
    assert_eq!(flickers[1]["polarity"], json!("dark_flash"));

    // Verify exact parity with xcloom_feel::analyze_frame_sequence.
    let feel_frames: Vec<FeelRgbaFrame> = seq
        .iter()
        .enumerate()
        .map(|(i, c)| FeelRgbaFrame::solid_rgb(16, 16, i as f64 * 8.33, c[0], c[1], c[2]))
        .collect();
    let ref_report = analyze_frame_sequence(&feel_frames)
        .as_measured()
        .unwrap()
        .clone();
    assert_eq!(ref_report.flickers.len(), 2);
    assert_eq!(
        flickers[0]["spike_start_frame"].as_u64().unwrap() as usize,
        ref_report.flickers[0].spike_start_frame
    );
    assert_eq!(
        flickers[1]["revert_frame"].as_u64().unwrap() as usize,
        ref_report.flickers[1].revert_frame
    );
}

#[tokio::test]
async fn item7_sandbox_board_confines_output_path_and_creates_boards_dir_only_after_success() {
    let (td, _state, router, token) = setup_state();
    let pkg_before = fs::read_to_string(td.path().join("Package.swift")).unwrap();
    let boards_dir = td.path().join(".xcloom/canvas/boards");

    let main_png = td.path().join("main_app.png");
    fs::write(&main_png, make_solid_png_bytes(24, 32, [30, 120, 220, 255])).unwrap();

    // 1. Passing "Package.swift" as output_path MUST be rejected; Package.swift untouched; no boards/ dir created.
    let (st_pkg, _) = post_json(
        &router,
        "/api/engines/sandbox/board",
        Some(&token),
        json!({
            "main_app_rel": "main_app.png",
            "output_path": "Package.swift"
        }),
    )
    .await;
    assert!(matches!(
        st_pkg,
        StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN
    ));
    assert_eq!(
        fs::read_to_string(td.path().join("Package.swift")).unwrap(),
        pkg_before
    );
    assert!(
        !boards_dir.exists(),
        "boards/ directory must not be created when output_path is rejected"
    );

    // 2. Repo-relative path outside `.xcloom/canvas/boards/` (even ending in .png) is rejected.
    let (st_repo_png, _) = post_json(
        &router,
        "/api/engines/sandbox/board",
        Some(&token),
        json!({
            "main_app_rel": "main_app.png",
            "output_path": "Sources/icon.png"
        }),
    )
    .await;
    assert_eq!(st_repo_png, StatusCode::FORBIDDEN);
    assert!(!boards_dir.exists());

    // 3. Path traversal `../escape.png` is rejected.
    let (st_trav, _) = post_json(
        &router,
        "/api/engines/sandbox/board",
        Some(&token),
        json!({
            "main_app_rel": "main_app.png",
            "output_path": ".xcloom/canvas/boards/../escape.png"
        }),
    )
    .await;
    assert!(matches!(
        st_trav,
        StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN
    ));
    assert!(!boards_dir.exists());

    // 4. Zero captured surfaces with valid output_path returns Unavailable composite and does NOT create boards/.
    let (st_unavail, unavail_body) = post_json(
        &router,
        "/api/engines/sandbox/board",
        Some(&token),
        json!({ "output_path": "empty.png" }),
    )
    .await;
    assert_eq!(st_unavail, StatusCode::OK);
    assert_eq!(unavail_body["captured_count"], json!(0));
    assert_eq!(unavail_body["composite"]["state"], json!("unavailable"));
    assert!(!boards_dir.exists());

    // 5. Valid composition with confined filename writes under `.xcloom/canvas/boards/` and preserves Unavailable slots.
    let (st_ok, ok_body) = post_json(
        &router,
        "/api/engines/sandbox/board",
        Some(&token),
        json!({
            "main_app_rel": "main_app.png",
            "output_path": "preview-board.png"
        }),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "{ok_body}");
    assert_eq!(ok_body["captured_count"], json!(1));
    assert_eq!(ok_body["composite"]["state"], json!("captured"));
    assert_eq!(
        ok_body["output_rel_path"],
        json!(".xcloom/canvas/boards/preview-board.png")
    );
    assert!(boards_dir.join("preview-board.png").is_file());
    // Other 3 surfaces remain explicitly unavailable.
    let slots = ok_body["slots"].as_array().unwrap();
    let unavail_slots = slots
        .iter()
        .filter(|s| s["status"]["state"] == "unavailable")
        .count();
    assert_eq!(unavail_slots, 3);
}

#[cfg(unix)]
fn create_unix_fifo(path: &Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    assert_eq!(
        rc,
        0,
        "mkfifo({}) failed: {}",
        path.display(),
        std::io::Error::last_os_error()
    );
}

/// Unblock a thread stuck in a blocking `open(fifo, O_RDONLY)` so a timeout failure exits
/// cleanly instead of hanging Tokio runtime shutdown when a regression reintroduces blocking.
#[cfg(unix)]
fn unblock_stuck_fifo_reader(path: &Path) {
    use std::os::unix::fs::OpenOptionsExt;
    let _ = fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path);
}

#[cfg(unix)]
#[tokio::test]
async fn item1_fifo_named_pipe_is_rejected_immediately_without_blocking() {
    use std::sync::mpsc;
    use std::time::Duration;
    let (td, _state, router, token) = setup_state();
    let timeout = Duration::from_secs(5);

    let probe_fifo = td.path().join("probe.fifo");
    create_unix_fifo(&probe_fifo);

    let frames_fifo_dir = td.path().join("frames_fifo");
    fs::create_dir_all(&frames_fifo_dir).unwrap();
    let frames_fifo = frames_fifo_dir.join("000.png");
    create_unix_fifo(&frames_fifo);

    let board_fifo = td.path().join("surface.png");
    create_unix_fifo(&board_fifo);

    let capsule_fifo = td.path().join("capsule.xclr");
    create_unix_fifo(&capsule_fifo);

    // 1. Direct sync read check in a background thread with bounded recv_timeout.
    let (tx, rx) = mpsc::channel();
    let direct_path = probe_fifo.clone();
    let handle = std::thread::spawn(move || {
        let res = read_file_nofollow_bounded(&direct_path, 1024);
        let _ = tx.send(res);
    });
    match rx.recv_timeout(timeout) {
        Ok(Err(EngineError::Forbidden(_))) => {
            let _ = handle.join();
        }
        Ok(other) => {
            let _ = handle.join();
            panic!("expected Forbidden for direct FIFO read, got: {other:?}");
        }
        Err(_) => {
            unblock_stuck_fifo_reader(&probe_fifo);
            let _ = handle.join();
            panic!("FIFO read hung instead of rejecting immediately");
        }
    }

    // 2. Each HTTP route check wrapped in an individual 5s timeout with unblock-on-timeout.
    let cases: [(&str, Value, &Path); 4] = [
        (
            "/api/engines/feel/audit",
            json!({ "probe_jsonl_rel": "probe.fifo" }),
            &probe_fifo,
        ),
        (
            "/api/engines/feel/audit",
            json!({ "frames_dir_rel": "frames_fifo" }),
            &frames_fifo,
        ),
        (
            "/api/engines/sandbox/board",
            json!({ "main_app_rel": "surface.png" }),
            &board_fifo,
        ),
        (
            "/api/engines/repro/inspect",
            json!({
                "capsule_path_rel": "capsule.xclr",
                "org_key_hex": "22".repeat(32)
            }),
            &capsule_fifo,
        ),
    ];

    for (uri, payload, fifo_path) in cases {
        match tokio::time::timeout(timeout, post_json(&router, uri, Some(&token), payload)).await {
            Ok((status, body)) => {
                assert_eq!(
                    status,
                    StatusCode::FORBIDDEN,
                    "expected 403 for FIFO on {uri}, got {status}: {body}"
                );
            }
            Err(_) => {
                unblock_stuck_fifo_reader(fifo_path);
                panic!(
                    "FIFO read hung instead of rejecting immediately on {uri} ({})",
                    fifo_path.display()
                );
            }
        }
    }
}

#[cfg(unix)]
#[tokio::test]
async fn item9_o_nofollow_rejects_symlink_reads_directly_and_via_api() {
    let (td, _state, router, token) = setup_state();
    let outside = TempDir::new().unwrap();
    let target_file = outside.path().join("target.jsonl");
    fs::write(&target_file, "{}\n").unwrap();

    let sym_path = td.path().join("link.jsonl");
    std::os::unix::fs::symlink(&target_file, &sym_path).unwrap();

    // Direct helper check: rejects symlink before and during open.
    let err = read_file_nofollow_bounded(&sym_path, 1024).unwrap_err();
    assert!(matches!(err, EngineError::Forbidden(_)));

    // End-to-end API check via feel/audit probe_jsonl_rel.
    let (st, _) = post_json(
        &router,
        "/api/engines/feel/audit",
        Some(&token),
        json!({ "probe_jsonl_rel": "link.jsonl" }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Deterministic TOCTOU test #1: file is a regular file at lstat time, then swapped to a
    // symlink strictly BEFORE `open(2)`. Only `O_NOFOLLOW` catches this (`ELOOP` -> 403).
    let canon_repo = fs::canonicalize(td.path()).unwrap();
    let toctou_sym = canon_repo.join("toctou_sym.jsonl");
    fs::write(&toctou_sym, "{}\n").unwrap();
    let target_clone = target_file.clone();
    test_hooks::register_before_open(&toctou_sym, move |p| {
        let _ = fs::remove_file(p);
        std::os::unix::fs::symlink(&target_clone, p).unwrap();
    });
    let (st_toctou_sym, body_sym) = post_json(
        &router,
        "/api/engines/feel/audit",
        Some(&token),
        json!({ "probe_jsonl_rel": "toctou_sym.jsonl" }),
    )
    .await;
    assert_eq!(st_toctou_sym, StatusCode::FORBIDDEN, "{body_sym}");
    assert!(
        body_sym["error"]
            .as_str()
            .unwrap_or("")
            .contains("O_NOFOLLOW"),
        "expected O_NOFOLLOW rejection on TOCTOU symlink swap, got: {body_sym}"
    );

    // Deterministic TOCTOU test #2: file is a regular file at lstat time, then swapped to a
    // FIFO strictly BEFORE `open(2)`. `O_NONBLOCK` + `fstat` rejects it without blocking.
    let toctou_fifo = canon_repo.join("toctou_fifo.jsonl");
    fs::write(&toctou_fifo, "{}\n").unwrap();
    test_hooks::register_before_open(&toctou_fifo, |p| {
        let _ = fs::remove_file(p);
        create_unix_fifo(p);
    });
    let toctou_res = match tokio::time::timeout(
        std::time::Duration::from_secs(5),
        post_json(
            &router,
            "/api/engines/feel/audit",
            Some(&token),
            json!({ "probe_jsonl_rel": "toctou_fifo.jsonl" }),
        ),
    )
    .await
    {
        Ok(res) => res,
        Err(_) => {
            unblock_stuck_fifo_reader(&toctou_fifo);
            panic!("FIFO read hung instead of rejecting immediately on TOCTOU FIFO swap");
        }
    };
    assert_eq!(toctou_res.0, StatusCode::FORBIDDEN, "{}", toctou_res.1);
}

#[tokio::test]
async fn repro_inspect_accepts_capsule_larger_than_axum_default_2mb_limit() {
    let (_td, _state, router, token) = setup_state();
    let org_key = [0x33u8; 32];
    let org_key_hex = hex::encode(org_key);
    let payload = ReproCapsulePayload {
        virtual_clock: VirtualClockSpec {
            anchor_unix_ms: 1_798_761_598_000,
            timezone_iana: "UTC".to_string(),
            locale_id: "en_US".to_string(),
        },
        keychain_shadow: KeychainShadowManifest { entries: vec![] },
        user_defaults_json: json!({ "mode": "large" }),
        sqlite_slices: BTreeMap::new(),
        network_exchanges: vec![NetworkExchange {
            method: "GET".to_string(),
            path_and_query: "/v1/asset.bin".to_string(),
            request_headers: BTreeMap::new(),
            request_body: None,
            status: 200,
            response_headers: BTreeMap::from([(
                "content-type".to_string(),
                "application/octet-stream".to_string(),
            )]),
            body: ExchangeBody::Bytes {
                data: b"large-asset".to_vec(),
            },
            recorded_at_unix_ms: 1_798_761_597_000,
        }],
        ui_breadcrumbs: vec![],
    };
    // Wrap compact valid JSON in a tiny RFC 8878 Zstd RAW-block frame followed by an
    // RFC 8878 §3.1.2 skippable frame (>2 MiB) so real AES-256-GCM + zstd streaming +
    // Axum body-limit paths run without scanning 2 MiB of padded JSON whitespace.
    let raw_json = serde_json::to_vec(&payload).unwrap();
    let skip_len = 2_097_200usize;
    let mut zstd_frame = Vec::with_capacity(raw_json.len() + skip_len + 32);
    zstd_frame.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD, 0xA0]);
    zstd_frame.extend_from_slice(&(raw_json.len() as u32).to_le_bytes());
    let hdr = 1u32 | ((raw_json.len() as u32) << 3);
    zstd_frame.extend_from_slice(&hdr.to_le_bytes()[..3]);
    zstd_frame.extend_from_slice(&raw_json);
    zstd_frame.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
    zstd_frame.extend_from_slice(&(skip_len as u32).to_le_bytes());
    zstd_frame.resize(zstd_frame.len() + skip_len, 0);
    let mut header = [0u8; 5];
    header[..4].copy_from_slice(XCLR_MAGIC);
    header[4] = XCLR_VERSION;
    let nonce = [0x34u8; 12];
    let ct = Aes256Gcm::new_from_slice(&org_key)
        .unwrap()
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &zstd_frame,
                aad: &header,
            },
        )
        .unwrap();
    let mut sealed = Vec::with_capacity(header.len() + nonce.len() + ct.len());
    sealed.extend_from_slice(&header);
    sealed.extend_from_slice(&nonce);
    sealed.extend_from_slice(&ct);
    assert!(
        sealed.len() > 2 * 1024 * 1024,
        "sealed ({}) must exceed 2 MiB",
        sealed.len()
    );

    let (st, resp) = post_json(
        &router,
        "/api/engines/repro/inspect",
        Some(&token),
        json!({
            "capsule_base64": BASE64_STANDARD.encode(&sealed),
            "org_key_hex": org_key_hex
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert_eq!(resp["capsule_bytes"], json!(sealed.len()));
    assert_eq!(resp["network_exchange_count"], json!(1));
    assert_eq!(resp["network_exchanges"][0]["path"], json!("/v1/asset.bin"));
}

#[tokio::test]
async fn repro_inspect_strips_raw_secrets_even_from_unscrubbed_xclr_capsule() {
    let (_td, _state, router, token) = setup_state();
    let org_key = [0x5Au8; 32];
    let org_key_hex = hex::encode(org_key);

    let raw_jwt = "RAW_UNSCRUBBED_JWT_9f8e7d6c";
    let raw_cookie = "sessionid=RAW_UNSCRUBBED_COOKIE_112233";
    let raw_refresh = "RAW_UNSCRUBBED_REFRESH_445566";
    let raw_query_secret = "RAW_UNSCRUBBED_QUERY_778899";
    let raw_defaults_secret = "RAW_UNSCRUBBED_DEFAULTS_AABBCC";
    let raw_kc_secret = "RAW_UNSCRUBBED_KEYCHAIN_DDEEFF";
    let raw_bc_secret = "RAW_UNSCRUBBED_BREADCRUMB_001122";
    let raw_sqlite_secret = b"RAW_UNSCRUBBED_SQLITE_334455";

    // Build an UN-SCRUBBED ReproCapsulePayload and encrypt it directly (bypassing seal_capsule!).
    let unscrubbed_payload = ReproCapsulePayload {
        virtual_clock: VirtualClockSpec {
            anchor_unix_ms: 1_798_761_598_000,
            timezone_iana: "UTC".to_string(),
            locale_id: "en_US".to_string(),
        },
        keychain_shadow: KeychainShadowManifest {
            entries: vec![KeychainShadowEntry {
                service: "com.acme.auth".to_string(),
                account: "bob".to_string(),
                access_group: None,
                shadow_value: raw_kc_secret.to_string(),
            }],
        },
        user_defaults_json: json!({
            "theme": "dark",
            "access_token": raw_defaults_secret
        }),
        sqlite_slices: BTreeMap::from([("cache.sqlite".to_string(), raw_sqlite_secret.to_vec())]),
        network_exchanges: vec![NetworkExchange {
            method: "POST".to_string(),
            path_and_query: format!("/v1/session?api_key={raw_query_secret}"),
            request_headers: BTreeMap::from([
                ("Authorization".to_string(), format!("Bearer {raw_jwt}")),
                ("Cookie".to_string(), raw_cookie.to_string()),
            ]),
            request_body: Some(format!("{{\"refresh_token\":\"{raw_refresh}\"}}").into_bytes()),
            status: 200,
            response_headers: BTreeMap::from([("Set-Cookie".to_string(), raw_cookie.to_string())]),
            body: ExchangeBody::Bytes {
                data: format!("{{\"token\":\"{raw_jwt}\"}}").into_bytes(),
            },
            recorded_at_unix_ms: 1_798_761_597_000,
        }],
        ui_breadcrumbs: vec![UiBreadcrumb {
            timestamp_unix_ms: 1_798_761_597_500,
            kind: "tap".to_string(),
            target: "SignInButton".to_string(),
            metadata: BTreeMap::from([("password".to_string(), raw_bc_secret.to_string())]),
        }],
    };

    // Encrypt WITHOUT calling seal_capsule so raw secrets really exist inside the ciphertext!
    let raw_json = serde_json::to_vec(&unscrubbed_payload).unwrap();
    let compressed = zstd::bulk::compress(&raw_json, 3).unwrap();
    let mut header = [0u8; 5];
    header[..4].copy_from_slice(XCLR_MAGIC);
    header[4] = XCLR_VERSION;
    let nonce = [0x12u8; 12];
    let cipher = Aes256Gcm::new_from_slice(&org_key).unwrap();
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: &compressed,
                aad: &header,
            },
        )
        .unwrap();
    let mut raw_xclr = Vec::new();
    raw_xclr.extend_from_slice(&header);
    raw_xclr.extend_from_slice(&nonce);
    raw_xclr.extend_from_slice(&ciphertext);

    let (st, resp) = post_json(
        &router,
        "/api/engines/repro/inspect",
        Some(&token),
        json!({
            "capsule_base64": BASE64_STANDARD.encode(&raw_xclr),
            "org_key_hex": org_key_hex
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{resp}");
    assert_eq!(resp["keychain_entries_count"], json!(1));
    assert_eq!(resp["keychain_services"], json!(["com.acme.auth"]));
    assert_eq!(resp["network_exchange_count"], json!(1));
    assert_eq!(resp["network_exchanges"][0]["path"], json!("/v1/session"));
    assert_eq!(resp["sqlite_slices"][0]["name"], json!("cache.sqlite"));
    assert_eq!(
        resp["sqlite_slices"][0]["byte_len"],
        json!(raw_sqlite_secret.len())
    );

    let resp_text = serde_json::to_string(&resp).unwrap();
    for forbidden in [
        raw_jwt,
        raw_cookie,
        raw_refresh,
        raw_query_secret,
        raw_defaults_secret,
        raw_kc_secret,
        raw_bc_secret,
        "RAW_UNSCRUBBED_SQLITE_334455",
        &org_key_hex,
    ] {
        assert!(
            !resp_text.contains(forbidden),
            "repro/inspect leaked raw secret '{forbidden}' in response: {resp_text}"
        );
    }
}

#[tokio::test]
async fn branches_classify_returns_real_gears() {
    let (_td, _state, router, token) = setup_state();

    // 1. Body-only Swift edit -> in_process_dylib.
    let (st1, r1) = post_json(
        &router,
        "/api/engines/branches/classify",
        Some(&token),
        json!({
            "diffs": [{
                "path": "Sources/HomeView.swift",
                "base_contents": "struct HomeView: View { var body: some View { Text(title()) }\n func title() -> String { \"A\" } }",
                "branch_contents": "struct HomeView: View { var body: some View { Text(title()) }\n func title() -> String { \"B\" } }"
            }]
        }),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(r1["switch_gear"]["gear"], json!("in_process_dylib"));

    // 2. Stored-property layout change -> the cold gear (incremental_ota).
    let (st2, r2) = post_json(
        &router,
        "/api/engines/branches/classify",
        Some(&token),
        json!({
            "diffs": [{
                "path": "Sources/UserModel.swift",
                "base_contents": "struct UserModel { let id: Int }",
                "branch_contents": "struct UserModel { let id: Int\n let badge: String }"
            }]
        }),
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(r2["switch_gear"]["gear"], json!("incremental_ota"));
    assert_eq!(r2["switch_gear"]["changed_types"], json!(["UserModel"]));

    // 3. Entitlements edit -> incremental_ota.
    let (st3, r3) = post_json(
        &router,
        "/api/engines/branches/classify",
        Some(&token),
        json!({
            "diffs": [{
                "path": "App/App.entitlements",
                "base_contents": "<plist></plist>",
                "branch_contents": "<plist><dict/></plist>"
            }]
        }),
    )
    .await;
    assert_eq!(st3, StatusCode::OK);
    assert_eq!(r3["switch_gear"]["gear"], json!("incremental_ota"));
}

#[cfg(feature = "studio-ui")]
#[test]
fn embedded_studio_ui_bundle_wires_all_engine_endpoints() {
    for route in [
        "/api/engines/branches/classify",
        "/api/engines/branches/sandbox/init",
        "/api/engines/branches/sandbox/switch",
        "/api/engines/branches/sandbox/reset",
        "/api/engines/feel/audit",
        "/api/engines/sandbox/board",
        "/api/engines/repro/inspect",
    ] {
        assert!(
            CANVAS_INDEX_HTML.contains(route),
            "embedded Canvas Studio UI bundle (ui/dist/index.html) is missing caller for {route}"
        );
    }
}
