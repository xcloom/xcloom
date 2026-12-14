use super::compare::{compare_artifact_directories, friendly_state_label, CompareDirsRequest};
use super::git_range::{compute_diff_ui_audit_findings_count, should_auto_upload};
use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use xcloom_canvas::diff_ui::{DiffUiReport, FeelSnapshot};
use xcloom_sim::png_diff::{encode_png_rgba, RgbaImage};
use xcloom_sim::{
    execute_parallel_matrix_shards_with_cancel, MatrixCapturePolicy, MatrixShardRunner,
    MatrixStateShard,
};

#[test]
fn unknown_state_ids_are_shown_as_they_are() {
    assert_eq!(
        friendly_state_label("cell-dark_ax_xxxl"),
        "cell-dark_ax_xxxl"
    );
    assert_eq!(friendly_state_label("dark_ax_xxxl"), "Dark + AX-XXXL");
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
async fn diff_ui_artifact_dir_mode_detects_visual_layout_feel_and_size_diffs() {
    let td = tempfile::tempdir().unwrap();
    let base_dir = td.path().join("base");
    let head_dir = td.path().join("head");
    let out_dir = td.path().join("out");
    let out_md = td.path().join("pr-card.md");
    fs::create_dir_all(&base_dir).unwrap();
    fs::create_dir_all(&head_dir).unwrap();

    let base_light = make_solid_png(32, 32, [240, 240, 240, 255]);
    let mut head_light_img = RgbaImage {
        width: 32,
        height: 32,
        pixels: [240u8, 240, 240, 255].repeat(32 * 32),
    };
    // Change a 16x16 quadrant (25% of pixels).
    for y in 0..16 {
        for x in 0..16 {
            let idx = (y * 32 + x) * 4;
            head_light_img.pixels[idx..idx + 4].copy_from_slice(&[20, 40, 220, 255]);
        }
    }
    let head_light = encode_png_rgba(&head_light_img).unwrap();
    let same_dark = make_solid_png(32, 32, [18, 20, 28, 255]);

    fs::write(base_dir.join("light_standard.png"), &base_light).unwrap();
    fs::write(head_dir.join("light_standard.png"), &head_light).unwrap();
    fs::write(base_dir.join("dark_standard.png"), &same_dark).unwrap();
    fs::write(head_dir.join("dark_standard.png"), &same_dark).unwrap();

    fs::write(
        base_dir.join("feel.json"),
        serde_json::to_vec(&FeelSnapshot {
            hitch_count: 0,
            max_hitch_ms: Some(8.0),
            p95_frame_ms: Some(8.5),
            ..FeelSnapshot::default()
        })
        .unwrap(),
    )
    .unwrap();
    fs::write(
        head_dir.join("feel.json"),
        serde_json::to_vec(&FeelSnapshot {
            hitch_count: 0,
            max_hitch_ms: Some(8.2),
            p95_frame_ms: Some(8.6),
            ..FeelSnapshot::default()
        })
        .unwrap(),
    )
    .unwrap();

    fs::write(
        base_dir.join("xray.json"),
        serde_json::to_vec(&serde_json::json!({
            "report": {
                "uncompressed_bytes": 1_000_000,
                "compressed_bytes": 400_000,
                "categories": [["Mach-O Binaries", 600_000], ["Assets", 400_000]]
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        head_dir.join("xray.json"),
        serde_json::to_vec(&serde_json::json!({
            "report": {
                "uncompressed_bytes": 1_050_000,
                "compressed_bytes": 420_000,
                "categories": [["Mach-O Binaries", 650_000], ["Assets", 400_000]]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let res = execute_diff_ui(&DiffUiOptions {
        base_dir: Some(base_dir.clone()),
        head_dir: Some(head_dir.clone()),
        out_dir: Some(out_dir.clone()),
        out_md: Some(out_md.clone()),
        pixel_threshold: Some(6),
        max_changed_pct: Some(10.0),
        ..DiffUiOptions::default()
    })
    .await
    .unwrap();

    assert_eq!(res.verdict, DiffUiVerdict::Fail);
    assert!(!res.ok);
    assert!(res.matrix_png.is_file());
    assert!(res.report_json.is_file());
    assert!(out_md.is_file());
    assert_eq!(res.state_diff_pngs.len(), 2);
    assert!(res.report.binary_size_delta.is_some());
    assert_eq!(
        res.report
            .binary_size_delta
            .as_ref()
            .unwrap()
            .bundle_delta_bytes,
        50_000
    );
    let md = fs::read_to_string(&out_md).unwrap();
    assert!(md.contains("XCLoom UI Regression Report: FAIL"));
    assert!(md.contains("diff-matrix.png"));
}

#[tokio::test]
async fn mcp_diff_ui_confines_out_dir_and_out_md_and_refuses_symlinks() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let outside = td.path().join("outside");
    let base_dir = td.path().join("base");
    let head_dir = td.path().join("head");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::create_dir_all(&base_dir).unwrap();
    fs::create_dir_all(&head_dir).unwrap();

    let png = make_solid_png(8, 8, [10, 20, 30, 255]);
    fs::write(base_dir.join("light.png"), &png).unwrap();
    fs::write(head_dir.join("light.png"), &png).unwrap();

    // 1. Escaping `out_md` outside repo must be rejected without writing the file.
    let escape_md = outside.join("pwn.md");
    let err = run_mcp_diff_ui(&serde_json::json!({
        "repo_dir": repo,
        "base_dir": base_dir,
        "head_dir": head_dir,
        "out_md": escape_md,
    }))
    .await
    .expect_err("must reject out_md outside repo");
    assert!(format!("{err:#}").contains("confined"), "{err:#}");
    assert!(!escape_md.exists());

    // 2. Escaping `out_dir` outside repo must be rejected.
    let escape_dir = outside.join("out");
    assert!(run_mcp_diff_ui(&serde_json::json!({
        "repo_dir": repo,
        "base_dir": base_dir,
        "head_dir": head_dir,
        "out_dir": escape_dir,
    }))
    .await
    .is_err());
    assert!(!escape_dir.exists());

    // 3. Symlinked leaf inside repo must be refused.
    #[cfg(unix)]
    {
        let victim = outside.join("victim.md");
        fs::write(&victim, "original").unwrap();
        let link_md = repo.join("link.md");
        std::os::unix::fs::symlink(&victim, &link_md).unwrap();
        let sym_err = run_mcp_diff_ui(&serde_json::json!({
            "repo_dir": repo,
            "base_dir": base_dir,
            "head_dir": head_dir,
            "out_md": link_md,
        }))
        .await
        .expect_err("must refuse symlinked out_md");
        assert!(format!("{sym_err:#}").contains("symlink"), "{sym_err:#}");
        assert_eq!(fs::read_to_string(&victim).unwrap(), "original");
    }

    // 4. Confined paths inside repo succeed and write out_md atomically.
    let confined_out = repo.join(".xcloom/diff-out");
    let confined_md = repo.join(".xcloom/pr.md");
    let ok_raw = run_mcp_diff_ui(&serde_json::json!({
        "repo_dir": repo,
        "base_dir": base_dir,
        "head_dir": head_dir,
        "out_dir": confined_out,
        "out_md": confined_md,
    }))
    .await
    .unwrap();
    let ok_doc: Value = serde_json::from_str(&ok_raw).unwrap();
    assert_eq!(ok_doc["verdict"], "pass");
    assert!(confined_md.is_file());
}

#[tokio::test]
async fn diff_ui_shutdown_select_drops_in_flight_work_and_runs_guards() {
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    let dropped = Arc::new(AtomicBool::new(false));
    struct DropSentinel(Arc<AtomicBool>);
    impl Drop for DropSentinel {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let d_clone = Arc::clone(&dropped);
    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let work = async move {
        let _guard = DropSentinel(d_clone);
        let _ = started_tx.send(());
        std::future::pending::<Result<DiffUiCommandOutput>>().await
    };
    let shutdown = async move {
        let _ = started_rx.await;
    };
    let err = run_diff_ui_with_shutdown(work, shutdown)
        .await
        .expect_err("shutdown must interrupt diff-ui with non-zero error");
    assert!(format!("{err:#}").contains("interrupted"), "{err:#}");
    assert!(
        dropped.load(Ordering::SeqCst),
        "RAII cleanup guards must run when diff-ui is interrupted"
    );
}

#[test]
fn diff_ui_surfaces_size_unavailable_warning_in_report_and_markdown() {
    let td = tempfile::tempdir().unwrap();
    let base_dir = td.path().join("base");
    let head_dir = td.path().join("head");
    let out_dir = td.path().join("out");
    fs::create_dir_all(&base_dir).unwrap();
    fs::create_dir_all(&head_dir).unwrap();
    let png = make_solid_png(8, 8, [90, 90, 90, 255]);
    fs::write(base_dir.join("light.png"), &png).unwrap();
    fs::write(head_dir.join("light.png"), &png).unwrap();

    let res = compare_artifact_directories(CompareDirsRequest {
        repo_root: td.path(),
        base_dir: &base_dir,
        head_dir: &head_dir,
        base_ref: "main".into(),
        head_ref: "HEAD".into(),
        base_commit: None,
        head_commit: None,
        scheme: None,
        out_dir: &out_dir,
        out_md: None,
        pixel_threshold: Some(6),
        max_changed_pct: None,
        no_pixel_budget: false,
        baseline_config: None,
        no_baseline_config: true,
        parallel_plan: None,
        parallel_telemetry: None,
        comment_pr: None,
        gh_repo: None,
        dry_run_comment: false,
        composite_image_url: None,
        run_url: None,
        size_unavailable: Some("base xray failed: invalid Mach-O".to_string()),
    })
    .unwrap();
    assert_eq!(
        res.size_unavailable.as_deref(),
        Some("base xray failed: invalid Mach-O")
    );
    assert_eq!(res.verdict, DiffUiVerdict::Warn);
    assert!(res
        .report
        .warn_reasons
        .iter()
        .any(|w| w.contains("size_unavailable")));
    assert!(res.markdown.contains("size_unavailable"));
    let persisted: Value =
        serde_json::from_str(&fs::read_to_string(&res.report_json).unwrap()).unwrap();
    assert_eq!(
        persisted["size_unavailable"],
        serde_json::json!("base xray failed: invalid Mach-O")
    );
}

#[tokio::test]
async fn diff_ui_init_baseline_respects_o_excl_force_masks_and_dry_run_pr_comment() {
    let td = tempfile::tempdir().unwrap();
    let mut env = xcloom_test_support::EnvGuard::new();
    env.isolate_cloud(&td.path().join("cloud"));
    let repo = td.path().join("repo");
    let base_dir = td.path().join("base");
    let head_dir = td.path().join("head");
    let out_dir = repo.join(".xcloom/diff-ui");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&base_dir).unwrap();
    fs::create_dir_all(&head_dir).unwrap();

    // 1. `--init-baseline` writes starter config and refuses overwrite without `--force`.
    let cfg_path = init_baseline_config_file(&repo, None, false).unwrap();
    assert!(cfg_path.is_file());
    let dup_err = init_baseline_config_file(&repo, None, false)
        .expect_err("must refuse overwriting existing baseline without --force");
    assert!(format!("{dup_err:#}").contains("--force"), "{dup_err:#}");
    init_baseline_config_file(&repo, None, true).unwrap();

    // 2. Diff inside top status bar (y < 5.5% of 100px = 6px) is masked by `ios-status-bar` preset.
    let base_png = make_solid_png(40, 100, [240, 240, 240, 255]);
    let mut head_img = RgbaImage {
        width: 40,
        height: 100,
        pixels: [240u8, 240, 240, 255].repeat(40 * 100),
    };
    for y in 0..4 {
        for x in 0..40 {
            let idx = (y * 40 + x) * 4;
            head_img.pixels[idx..idx + 4].copy_from_slice(&[10, 10, 220, 255]);
        }
    }
    let head_png = encode_png_rgba(&head_img).unwrap();
    fs::write(base_dir.join("light_standard.png"), &base_png).unwrap();
    fs::write(head_dir.join("light_standard.png"), &head_png).unwrap();

    let res = execute_diff_ui(&DiffUiOptions {
        repo: repo.clone(),
        base_dir: Some(base_dir.clone()),
        head_dir: Some(head_dir.clone()),
        out_dir: Some(out_dir.clone()),
        comment_pr: Some(42),
        gh_repo: Some("acme/ios-app".to_string()),
        dry_run_comment: true,
        ..DiffUiOptions::default()
    })
    .await
    .unwrap();

    assert_eq!(res.verdict, DiffUiVerdict::Pass);
    assert!(res.baseline_config_path.is_some());
    assert!(res.masked_pixels_total > 0);
    assert!(res
        .active_ignore_regions
        .iter()
        .any(|m| m.contains("ios-status-bar")));
    let pr = res.pr_comment.as_ref().expect("dry-run PR comment report");
    assert!(pr.dry_run);
    assert_eq!(pr.pr_number, 42);
    assert!(pr.body.contains("<!-- xcloom-diff-ui-card:v1 -->"));
    assert!(pr.body.contains("masked px"));

    // 3. Disabling auto-discovery sees the unmasked status bar pixels and fails max_changed_pct.
    let unmasked = execute_diff_ui(&DiffUiOptions {
        repo,
        base_dir: Some(base_dir),
        head_dir: Some(head_dir),
        out_dir: Some(out_dir),
        no_baseline_config: true,
        max_changed_pct: Some(0.5),
        ..DiffUiOptions::default()
    })
    .await
    .unwrap();
    assert_eq!(unmasked.masked_pixels_total, 0);
    assert_eq!(unmasked.verdict, DiffUiVerdict::Fail);
}

#[test]
fn auto_upload_happens_only_for_a_real_pr_comment_with_credentials_and_no_given_image() {
    let url = Some("https://ci.example/matrix.png");
    // (--comment-pr, --dry-run-comment, --composite-image-url, logged in) => auto-upload
    let cases = [
        ((Some(42), false, None, true), true),
        ((Some(42), true, None, true), false),
        ((Some(42), false, url, true), false),
        ((Some(42), false, None, false), false),
        ((None, true, None, true), false),
        ((None, false, None, true), false),
        ((Some(42), true, url, false), false),
    ];
    for ((pr, dry_run, image, logged_in), want) in cases {
        assert_eq!(
            should_auto_upload(pr, dry_run, image, logged_in),
            want,
            "comment_pr={pr:?} dry_run={dry_run} image={image:?} logged_in={logged_in}"
        );
    }
}

/// With XCLoom Cloud credentials present, `--comment-pr N --dry-run-comment` renders the
/// comment without sending anything to the cloud. Adding `--upload` to the same flags sends
/// the upload to the same server: the dry run does not override an explicit upload, and the
/// server was reachable all along.
#[tokio::test]
async fn diff_ui_dry_run_comment_sends_nothing_to_a_logged_in_cloud() {
    use axum::http::{Method, StatusCode, Uri};
    use std::sync::Mutex;

    let td = tempfile::tempdir().unwrap();
    let calls: Arc<Mutex<Vec<(Method, String)>>> = Arc::default();
    let seen = Arc::clone(&calls);
    let app = axum::Router::new().fallback(move |method: Method, uri: Uri| {
        let seen = Arc::clone(&seen);
        async move {
            seen.lock().unwrap().push((method, uri.path().to_string()));
            StatusCode::SERVICE_UNAVAILABLE
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut env = xcloom_test_support::EnvGuard::new();
    env.isolate_cloud(&td.path().join("cloud"))
        .set("XCLOOM_CLOUD_URL", format!("http://{addr}"))
        .set("XCLOOM_TOKEN", "vxe_diff_ui_dry_run_test");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let repo = td.path().join("repo");
    let (base_dir, head_dir) = (td.path().join("base"), td.path().join("head"));
    for dir in [&repo, &base_dir, &head_dir] {
        fs::create_dir_all(dir).unwrap();
    }
    let png = make_solid_png(8, 8, [240, 240, 240, 255]);
    fs::write(base_dir.join("light_standard.png"), &png).unwrap();
    fs::write(head_dir.join("light_standard.png"), &png).unwrap();
    let opts = DiffUiOptions {
        repo,
        base_dir: Some(base_dir),
        head_dir: Some(head_dir),
        out_dir: Some(td.path().join("repo/.xcloom/diff-ui")),
        no_baseline_config: true,
        comment_pr: Some(42),
        gh_repo: Some("acme/ios-app".to_string()),
        dry_run_comment: true,
        json: true,
        ..DiffUiOptions::default()
    };

    let res = execute_diff_ui(&opts).await.unwrap();
    let pr = res.pr_comment.as_ref().expect("dry-run PR comment report");
    assert!(pr.dry_run);
    assert_eq!(pr.pr_number, 42);
    assert!(pr.body.contains("diff-matrix.png"), "{}", pr.body);
    assert!(res.cloud_audit.is_none());
    assert_eq!(calls.lock().unwrap().as_slice(), []);

    let err = execute_diff_ui(&DiffUiOptions {
        upload: true,
        ..opts
    })
    .await
    .unwrap_err();
    assert!(format!("{err:#}").contains("/v1/audits"), "{err:#}");
    assert_eq!(
        calls.lock().unwrap().as_slice(),
        [(Method::POST, "/v1/audits".to_string())]
    );
}

#[tokio::test]
async fn diff_ui_shutdown_cancels_parallel_shards_and_joins_before_dropping_worktree() {
    use std::sync::Mutex;
    use xcloom_sim::{plan_parallel_matrix, ParallelMatrixPlanInput};

    let events: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    struct FakeWorktreeDrop(Arc<Mutex<Vec<&'static str>>>);
    impl Drop for FakeWorktreeDrop {
        fn drop(&mut self) {
            self.0.lock().unwrap().push("worktree_dropped");
        }
    }

    struct CancellingShardRunner {
        started_tx: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        events: Arc<Mutex<Vec<&'static str>>>,
    }
    impl MatrixShardRunner for CancellingShardRunner {
        type Output = String;

        fn run_shard(
            &self,
            shard: &MatrixStateShard,
            cancel: &AtomicBool,
        ) -> Result<Vec<Self::Output>> {
            if shard.shard_index == 0
                && let Some(tx) = self.started_tx.lock().unwrap().take()
            {
                let _ = tx.send(());
            }
            while !cancel.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            self.events.lock().unwrap().push("shard_exited");
            bail!("canceled")
        }
    }

    let cancel_ctx = ParallelCancelContext::new();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let events_work = Arc::clone(&events);
    let ctx_work = cancel_ctx.clone();

    let work = async move {
        let retention = Arc::new(FakeWorktreeDrop(Arc::clone(&events_work)));
        let plan = plan_parallel_matrix(&ParallelMatrixPlanInput {
            requested_parallel: 2,
            states: vec!["s1".into(), "s2".into()],
            host_load_1m: 1.0,
            active_sim_effective_weight: 0.0,
            max_effective_weight: 4.0,
            max_host_load: 60.0,
            slim_enabled: true,
        });
        let runner = CancellingShardRunner {
            started_tx: Mutex::new(Some(started_tx)),
            events: Arc::clone(&events_work),
        };
        let cancel_flag = Arc::clone(&ctx_work.cancel);
        let worker_guard = ctx_work.track_worker();
        let retention_bg = Arc::clone(&retention);
        let _ = tokio::task::spawn_blocking(move || {
            let _worker_guard = worker_guard;
            let _retention_bg = retention_bg;
            execute_parallel_matrix_shards_with_cancel(&plan, &runner, cancel_flag)
        })
        .await;
        unreachable!("shutdown should interrupt before returning")
    };

    let shutdown = async move {
        let _ = started_rx.await;
    };

    let err = run_diff_ui_with_cancel_and_shutdown(work, cancel_ctx.clone(), shutdown)
        .await
        .expect_err("must return interrupted error");
    assert!(format!("{err:#}").contains("interrupted"), "{err:#}");
    assert!(cancel_ctx.is_cancelled());

    let log = events.lock().unwrap().clone();
    assert_eq!(
        log.last().copied(),
        Some("worktree_dropped"),
        "worktree run_dir must drop strictly AFTER every shard exits: {log:?}"
    );
    assert!(
        log.iter().filter(|&&e| e == "shard_exited").count() >= 1,
        "at least one active shard must have exited cleanly before worktree drop: {log:?}"
    );
}

#[tokio::test]
async fn diff_ui_default_flags_fail_total_visual_change_and_missing_states_in_head() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();

    // G1: 100% pixel difference with default flags (no baseline config, no --max-changed-pct)
    // MUST fail closed instead of returning Pass.
    let base_a = td.path().join("base-a");
    let head_a = td.path().join("head-a");
    let out_a = td.path().join("out-a");
    fs::create_dir_all(&base_a).unwrap();
    fs::create_dir_all(&head_a).unwrap();
    let white = make_solid_png(16, 16, [255, 255, 255, 255]);
    let black = make_solid_png(16, 16, [0, 0, 0, 255]);
    fs::write(base_a.join("light_standard.png"), &white).unwrap();
    fs::write(head_a.join("light_standard.png"), &black).unwrap();

    let res_g1 = execute_diff_ui(&DiffUiOptions {
        repo: repo.clone(),
        base_dir: Some(base_a.clone()),
        head_dir: Some(head_a.clone()),
        out_dir: Some(out_a),
        no_baseline_config: true,
        ..DiffUiOptions::default()
    })
    .await
    .unwrap();
    assert_eq!(res_g1.verdict, DiffUiVerdict::Fail);
    assert!(!res_g1.ok);
    assert_eq!(res_g1.report.budget_source.as_deref(), Some("default"));
    assert!(res_g1
        .report
        .fail_reasons
        .iter()
        .any(|r| r.contains("exceeds default max budget")));
    let persisted_g1: Value =
        serde_json::from_str(&fs::read_to_string(&res_g1.report_json).unwrap()).unwrap();
    assert_eq!(persisted_g1["verdict"], "fail");
    assert_eq!(persisted_g1["budget_source"], "default");

    // Explicit --no-pixel-budget opts out cleanly.
    let res_opt_out = execute_diff_ui(&DiffUiOptions {
        repo: repo.clone(),
        base_dir: Some(base_a),
        head_dir: Some(head_a),
        out_dir: Some(td.path().join("out-opt-out")),
        no_baseline_config: true,
        no_pixel_budget: true,
        ..DiffUiOptions::default()
    })
    .await
    .unwrap();
    assert_eq!(res_opt_out.verdict, DiffUiVerdict::Pass);
    assert!(res_opt_out.ok);
    assert_eq!(
        res_opt_out.report.budget_source.as_deref(),
        Some("disabled")
    );

    // G2: base has 3 states and head only has 1 -> MUST fail reporting the 2 missing states.
    let base_b = td.path().join("base-b");
    let head_b = td.path().join("head-b");
    let out_b = td.path().join("out-b");
    fs::create_dir_all(&base_b).unwrap();
    fs::create_dir_all(&head_b).unwrap();
    fs::write(base_b.join("light_standard.png"), &white).unwrap();
    fs::write(base_b.join("dark_standard.png"), &white).unwrap();
    fs::write(base_b.join("compact_se.png"), &white).unwrap();
    fs::write(head_b.join("light_standard.png"), &white).unwrap();

    let res_g2 = execute_diff_ui(&DiffUiOptions {
        repo: repo.clone(),
        base_dir: Some(base_b.clone()),
        head_dir: Some(head_b.clone()),
        out_dir: Some(out_b),
        no_baseline_config: true,
        ..DiffUiOptions::default()
    })
    .await
    .unwrap();
    assert_eq!(res_g2.verdict, DiffUiVerdict::Fail);
    assert!(!res_g2.ok);
    assert_eq!(
        res_g2.report.missing_in_head,
        vec!["compact_se".to_string(), "dark_standard".to_string()]
    );
    assert!(res_g2.report.added_in_head.is_empty());
    assert!(res_g2
        .report
        .fail_reasons
        .iter()
        .any(|r| r.contains("compact_se") && r.contains("dark_standard")));
    let persisted_g2: Value =
        serde_json::from_str(&fs::read_to_string(&res_g2.report_json).unwrap()).unwrap();
    assert_eq!(
        persisted_g2["missing_in_head"],
        serde_json::json!(["compact_se", "dark_standard"])
    );

    // When head contains all base states plus a newly added state, added_in_head is recorded
    // informatively without failing the verdict.
    fs::write(head_b.join("dark_standard.png"), &white).unwrap();
    fs::write(head_b.join("compact_se.png"), &white).unwrap();
    fs::write(head_b.join("rtl.png"), &white).unwrap();
    let res_added = execute_diff_ui(&DiffUiOptions {
        repo,
        base_dir: Some(base_b),
        head_dir: Some(head_b),
        out_dir: Some(td.path().join("out-added")),
        no_baseline_config: true,
        ..DiffUiOptions::default()
    })
    .await
    .unwrap();
    assert_eq!(res_added.verdict, DiffUiVerdict::Pass);
    assert!(res_added.ok);
    assert!(res_added.report.missing_in_head.is_empty());
    assert_eq!(res_added.report.added_in_head, vec!["rtl".to_string()]);
}

#[tokio::test]
async fn diff_ui_rejects_conflicting_or_invalid_pixel_budget_and_labels_mixed_baseline_source() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let base_dir = td.path().join("base");
    let head_dir = td.path().join("head");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&base_dir).unwrap();
    fs::create_dir_all(&head_dir).unwrap();
    let white = make_solid_png(16, 16, [255, 255, 255, 255]);
    let black = make_solid_png(16, 16, [0, 0, 0, 255]);
    fs::write(base_dir.join("light_standard.png"), &white).unwrap();
    fs::write(head_dir.join("light_standard.png"), &black).unwrap();
    fs::write(base_dir.join("dark_standard.png"), &white).unwrap();
    fs::write(head_dir.join("dark_standard.png"), &white).unwrap();

    // 1. Conflicting `no_pixel_budget: true` + `max_changed_pct: Some(...)` MUST fail as usage_error.
    let conflict_err = execute_diff_ui(&DiffUiOptions {
        repo: repo.clone(),
        base_dir: Some(base_dir.clone()),
        head_dir: Some(head_dir.clone()),
        out_dir: Some(td.path().join("out-conflict")),
        no_baseline_config: true,
        no_pixel_budget: true,
        max_changed_pct: Some(1.0),
        ..DiffUiOptions::default()
    })
    .await
    .unwrap_err();
    assert_eq!(crate::output::error_code(&conflict_err), "usage_error");

    // 2. NaN and out-of-range `max_changed_pct` MUST fail closed as usage_error.
    for bad_pct in [f64::NAN, f64::INFINITY, -0.1, 100.1] {
        let err = execute_diff_ui(&DiffUiOptions {
            repo: repo.clone(),
            base_dir: Some(base_dir.clone()),
            head_dir: Some(head_dir.clone()),
            out_dir: Some(td.path().join("out-bad-pct")),
            no_baseline_config: true,
            max_changed_pct: Some(bad_pct),
            ..DiffUiOptions::default()
        })
        .await
        .unwrap_err();
        assert_eq!(
            crate::output::error_code(&err),
            "usage_error",
            "expected usage_error for max_changed_pct={bad_pct}, got {err:#}"
        );
    }

    // 3. Baseline config with only a per-state override for dark_standard (no global default)
    //    must label budget_source as `baseline_config+default` when light_standard falls back.
    let partial_cfg = repo.join(".xcloom-ui-baseline.json");
    fs::write(
        &partial_cfg,
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 1,
            "states": {
                "dark_standard": {
                    "max_changed_percent": 2.0
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let mixed = execute_diff_ui(&DiffUiOptions {
        repo,
        base_dir: Some(base_dir),
        head_dir: Some(head_dir),
        out_dir: Some(td.path().join("out-mixed")),
        ..DiffUiOptions::default()
    })
    .await
    .unwrap();
    assert_eq!(mixed.verdict, DiffUiVerdict::Fail);
    assert_eq!(
        mixed.report.budget_source.as_deref(),
        Some("baseline_config+default")
    );
    assert_eq!(mixed.report.default_max_changed_percent, Some(0.5));
    // Budget failure with zero layout issues must report findings_count >= 1 (1 failing state).
    assert_eq!(compute_diff_ui_audit_findings_count(&mixed.report), 1);
}

#[test]
fn compute_diff_ui_audit_findings_count_includes_pixel_budget_without_double_counting_layout() {
    let mut rep = DiffUiReport {
        base_ref: "base".into(),
        head_ref: "head".into(),
        base_commit: None,
        head_commit: None,
        verdict: DiffUiVerdict::Pass,
        fail_reasons: Vec::new(),
        warn_reasons: Vec::new(),
        states: Vec::new(),
        missing_in_head: Vec::new(),
        added_in_head: Vec::new(),
        budget_source: Some("default".into()),
        default_max_changed_percent: Some(0.5),
        max_changed_percent: 0.0,
        total_new_layout_issues: 0,
        total_resolved_layout_issues: 0,
        total_new_critical_issues: 0,
        feel_delta: None,
        binary_size_delta: None,
    };
    assert_eq!(compute_diff_ui_audit_findings_count(&rep), 0);

    // Two pixel budget overruns with zero layout issues -> findings_count == 2.
    rep.verdict = DiffUiVerdict::Fail;
    rep.fail_reasons = vec![
        "Light · Standard: changed pixels 70.74% exceeds default max budget 0.50%".into(),
        "Dark · Standard: changed pixels 12.10% exceeds default max budget 0.50%".into(),
    ];
    assert_eq!(compute_diff_ui_audit_findings_count(&rep), 2);

    // Layout summary fail reason does not double-count if layout issues are counted separately,
    // and even when `states` has no attached layout detail a fail verdict still counts >= 1.
    rep.fail_reasons = vec!["Light · Standard: 3 new critical layout regression(s)".into()];
    assert_eq!(compute_diff_ui_audit_findings_count(&rep), 1);
}

#[test]
fn diff_ui_options_honors_all_nine_matrix_keys_and_sim_defaults() {
    let td = tempfile::tempdir().unwrap();
    fs::write(
        td.path().join(".xcloom.json"),
        r#"{
            "sim": {
                "device_type": "iphone-pro",
                "runtime": "27.3",
                "min_os": "27.0",
                "stock": true
            },
            "matrix": {
                "devices": ["iphone-se", "iphone-pro"],
                "states": "light,dark",
                "launch_args": ["-UI_TEST", "1"],
                "tap": ["Settings", "Account"],
                "open_url": "myapp://profile",
                "wait_for": "Sign Out",
                "seed": "logged-in",
                "settle_ms": 1200,
                "capture": "offscreen"
            }
        }"#,
    )
    .unwrap();

    let merged = DiffUiOptions::default().with_repo_config_defaults(td.path());
    assert_eq!(merged.devices, vec!["iphone-se", "iphone-pro"]);
    assert_eq!(merged.runtime.as_deref(), Some("27.3"));
    assert_eq!(merged.min_os.as_deref(), Some("27.0"));
    assert!(merged.stock);
    assert_eq!(merged.states.as_deref(), Some("light,dark"));
    assert_eq!(merged.launch_args, vec!["-UI_TEST", "1"]);
    assert_eq!(merged.taps, vec!["Settings", "Account"]);
    assert_eq!(merged.open_url.as_deref(), Some("myapp://profile"));
    assert_eq!(merged.wait_for.as_deref(), Some("Sign Out"));
    assert_eq!(merged.seed.as_deref(), Some("logged-in"));
    assert_eq!(merged.settle_ms, 1200);
    assert_eq!(merged.capture, MatrixCapturePolicy::Offscreen);
    let cap = merged.capture_settings();
    assert_eq!(cap.launch_args, vec!["-UI_TEST", "1"]);
    assert_eq!(cap.sweep.policy, MatrixCapturePolicy::Offscreen);
    assert_eq!(cap.sweep.settle_max_ms, 1200);
}
