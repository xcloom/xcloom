use super::*;
use crate::layout_audit::{
    LayoutAuditIssue, LayoutAuditReport, HIG_TAP_TARGET_TOO_SMALL, TEXT_TRUNCATION,
    VIEWPORT_OVERFLOW,
};
use crate::matrix_act::fill_rect_rgba;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;
use xcloom_sim::png_diff::{decode_png_rgba, encode_png_rgba, RgbaImage};

fn solid_png(w: u32, h: u32, rgba: [u8; 4]) -> Vec<u8> {
    let img = RgbaImage {
        width: w,
        height: h,
        pixels: rgba.repeat((w as usize) * (h as usize)),
    };
    encode_png_rgba(&img).unwrap()
}

fn paint_box_png(w: u32, h: u32, bg: [u8; 4], rect: (u32, u32, u32, u32), fg: [u8; 4]) -> Vec<u8> {
    let mut img = RgbaImage {
        width: w,
        height: h,
        pixels: bg.repeat((w as usize) * (h as usize)),
    };
    fill_rect_rgba(&mut img, rect.0, rect.1, rect.2, rect.3, fg);
    encode_png_rgba(&img).unwrap()
}

fn run_git_ok(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "core.fsync=none",
            "-c",
            "gc.auto=0",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_fast_git_repo(repo: &Path, branch: &str, fast_import_stream: &str) {
    use std::io::Write;
    use std::process::Stdio;
    run_git_ok(repo, &["init", "-q", "-b", branch]);
    let cfg_path = repo.join(".git/config");
    if let Ok(mut cfg) = fs::read_to_string(&cfg_path) {
        cfg.push_str(
            "\n[core]\n\tfsync = none\n\tfsmonitor = false\n[gc]\n\tauto = 0\n[commit]\n\tgpgsign = false\n",
        );
        fs::write(&cfg_path, cfg).unwrap();
    }
    let mut child = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["-c", "core.fsync=none", "fast-import", "--quiet"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(fast_import_stream.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "git fast-import failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    run_git_ok(repo, &["checkout", "-q", "-f", branch]);
}

#[test]
fn parse_diff_ui_range_handles_valid_specs_and_rejects_malicious_inputs() {
    let two = parse_diff_ui_range("main..feat/ui-card").unwrap();
    assert_eq!(two.base_ref, "main");
    assert_eq!(two.head_ref, "feat/ui-card");
    assert_eq!(two.kind, DiffRangeKind::TwoDot);

    let three = parse_diff_ui_range("origin/main...HEAD~1").unwrap();
    assert_eq!(three.base_ref, "origin/main");
    assert_eq!(three.head_ref, "HEAD~1");
    assert_eq!(three.kind, DiffRangeKind::ThreeDot);

    let single = parse_diff_ui_range("v1.2.3").unwrap();
    assert_eq!(single.base_ref, "v1.2.3");
    assert_eq!(single.head_ref, "HEAD");
    assert_eq!(single.kind, DiffRangeKind::SingleBase);

    let invalid = [
        "",
        "-c",
        "--upload-pack=evil",
        "main..-c",
        "a;b",
        "main..head;id",
        "../x",
        "a/../b",
        "main..a..b",
        "main....head",
        "..HEAD",
        "main..",
        "main head",
        "main\tHEAD",
        "$(whoami)",
        "main|cat",
        "feat/branch.lock",
    ];
    for bad in invalid {
        assert!(
            parse_diff_ui_range(bad).is_err(),
            "expected invalid diff-ui ref '{bad}' to be rejected"
        );
    }
}

#[test]
fn worktree_pair_checks_out_two_refs_and_cleans_up_on_drop() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let scratch = tmp.path().join("scratch");
    fs::create_dir_all(&repo).unwrap();

    init_fast_git_repo(
        &repo,
        "main",
        concat!(
            "commit refs/heads/main\n",
            "mark :1\n",
            "committer Test Author <test@local.invalid> 1700000001 +0000\n",
            "data 7\ninitial\n",
            "M 100644 inline View.swift\n",
            "data 16\nlet version = 1\n\n",
            "commit refs/heads/main\n",
            "mark :2\n",
            "committer Test Author <test@local.invalid> 1700000002 +0000\n",
            "data 6\nsecond\n",
            "from :1\n",
            "M 100644 inline View.swift\n",
            "data 16\nlet version = 2\n\n",
        ),
    );
    let shas = run_git_ok(&repo, &["rev-list", "--reverse", "HEAD"]);
    let mut lines = shas.lines();
    let base_sha = lines.next().unwrap().to_string();
    let head_sha = lines.next().unwrap().to_string();

    // Leave a dirty uncommitted edit in the caller's repo to verify it is never touched.
    fs::write(repo.join("View.swift"), "let version = 999\n").unwrap();

    let captured_run_dir: PathBuf;
    {
        let pair = DiffUiWorktreePair::checkout(&repo, &base_sha, &head_sha, &scratch).unwrap();
        captured_run_dir = pair.run_dir().to_path_buf();
        assert_eq!(pair.base_commit(), base_sha);
        assert_eq!(pair.head_commit(), head_sha);
        assert_eq!(
            fs::read_to_string(pair.base_path().join("View.swift")).unwrap(),
            "let version = 1\n"
        );
        assert_eq!(
            fs::read_to_string(pair.head_path().join("View.swift")).unwrap(),
            "let version = 2\n"
        );
        let wt_list = run_git_ok(&repo, &["worktree", "list", "--porcelain"]);
        assert!(wt_list.contains(&pair.base_path().to_string_lossy().to_string()));
        assert!(wt_list.contains(&pair.head_path().to_string_lossy().to_string()));
    }

    // After Drop: both worktrees and scratch run dir are gone, and git worktree list is clean.
    assert!(!captured_run_dir.exists());
    let wt_list_after = run_git_ok(&repo, &["worktree", "list", "--porcelain"]);
    let wt_entries = wt_list_after
        .lines()
        .filter(|l| l.starts_with("worktree "))
        .count();
    assert_eq!(
        wt_entries, 1,
        "expected only main worktree, got:\n{wt_list_after}"
    );
    assert_eq!(
        fs::read_to_string(repo.join("View.swift")).unwrap(),
        "let version = 999\n"
    );
}

#[test]
fn pixel_diff_identical_localized_mismatch_and_red_box_overlay() {
    let base_png = solid_png(64, 48, [240, 240, 240, 255]);
    let identical = compare_png_frames(&base_png, &base_png, &PixelDiffOptions::default()).unwrap();
    assert_eq!(identical.changed_pixels, 0);
    assert_eq!(identical.changed_percent, 0.0);
    assert_eq!(identical.max_channel_delta, 0);
    assert_eq!(identical.mean_rgb_delta, 0.0);
    assert!(!identical.size_mismatch);
    assert!(identical.changed_bbox.is_none());
    let decoded_panel = decode_png_rgba(&identical.panel_png).unwrap();
    assert!(decoded_panel.width > 64 * 3);
    assert!(decoded_panel.height > 48);

    // Localized 4x3 edit at x=10..14, y=8..11
    let edited_png = paint_box_png(
        64,
        48,
        [240, 240, 240, 255],
        (10, 8, 4, 3),
        [40, 40, 40, 255],
    );
    let opts_with_box = PixelDiffOptions {
        new_issue_rects: vec![IssueAnnotationRect {
            x: 20.0,
            y: 12.0,
            w: 18.0,
            h: 14.0,
            code: Some(VIEWPORT_OVERFLOW.to_string()),
            label: Some("btn_buy".to_string()),
        }],
        ..PixelDiffOptions::default()
    };
    let localized = compare_png_frames(&base_png, &edited_png, &opts_with_box).unwrap();
    assert_eq!(localized.total_pixels, 64 * 48);
    assert_eq!(localized.changed_pixels, 12);
    assert_eq!(localized.changed_bbox, Some([10, 8, 13, 10]));
    assert_eq!(localized.max_channel_delta, 200);
    assert!((localized.changed_percent - (12.0 / 3072.0 * 100.0)).abs() < 1e-9);
    assert_eq!(localized.annotated_issues_count, 1);

    // Confirm vivid red overlay pixel exists on the Head panel inside the rendered 3-panel PNG.
    let panel_img = decode_png_rgba(&localized.panel_png).unwrap();
    let has_vivid_red = panel_img
        .pixels
        .as_chunks::<4>()
        .0
        .contains(&[239, 36, 48, 255]);
    assert!(has_vivid_red, "expected vivid red issue box on Head panel");

    // Mismatched dimensions: 40x30 vs 60x50
    let small_png = solid_png(40, 30, [200, 200, 200, 255]);
    let larger_png = solid_png(60, 50, [200, 200, 200, 255]);
    let mismatched =
        compare_png_frames(&small_png, &larger_png, &PixelDiffOptions::default()).unwrap();
    assert!(mismatched.size_mismatch);
    assert_eq!(mismatched.compared_width, 60);
    assert_eq!(mismatched.compared_height, 50);
    assert_eq!(mismatched.changed_pixels, 60 * 50 - 40 * 30);
    assert!(decode_png_rgba(&mismatched.panel_png).is_ok());

    // 2x2 composite PNG across 4 states
    let matrix_inputs: Vec<StateDiffCompositeInput> = [
        ("compact_light", "Compact Light"),
        ("standard_light", "Standard Light"),
        ("dark", "Dark"),
        ("dark_ax_xxxl", "Dark + AX-XXXL"),
    ]
    .iter()
    .enumerate()
    .map(|(idx, (id, lbl))| StateDiffCompositeInput {
        state_id: (*id).to_string(),
        label: (*lbl).to_string(),
        panel_png: if idx == 3 {
            localized.panel_png.clone()
        } else {
            identical.panel_png.clone()
        },
        changed_percent: if idx == 3 {
            localized.changed_percent
        } else {
            0.0
        },
        new_layout_issues: usize::from(idx == 3),
        size_mismatch: false,
    })
    .collect();

    let matrix_png = compose_diff_ui_matrix_png(&matrix_inputs).unwrap();
    let decoded_matrix = decode_png_rgba(&matrix_png).unwrap();
    assert!(decoded_matrix.width > decoded_panel.width * 2);
    assert!(decoded_matrix.height > decoded_panel.height * 2);
}

#[test]
fn layout_feel_binary_size_comparators_and_pr_markdown_card() {
    let issue = |code: &str, severity: &str, el: &str, msg: &str| LayoutAuditIssue {
        code: code.to_string(),
        severity: severity.to_string(),
        element_id: Some(el.to_string()),
        related_element_id: None,
        message: msg.to_string(),
        suggestion: "Adjust layout constraints".to_string(),
    };

    let base_audit = LayoutAuditReport {
        node_id: "base".to_string(),
        viewport_width_pt: 393.0,
        viewport_height_pt: 852.0,
        passed: false,
        score: 76,
        issues: vec![
            issue(
                HIG_TAP_TARGET_TOO_SMALL,
                "warning",
                "btn_close",
                "Button 'Close' frame measures 32x32pt",
            ),
            issue(
                TEXT_TRUNCATION,
                "error",
                "lbl_old",
                "Text in lbl_old 'Old' is reported truncated",
            ),
        ],
        evidence: "provided".to_string(),
        source: "uikit_view_hierarchy".to_string(),
        limitations: Vec::new(),
    };
    let head_audit = LayoutAuditReport {
        node_id: "head".to_string(),
        viewport_width_pt: 393.0,
        viewport_height_pt: 852.0,
        passed: false,
        score: 68,
        issues: vec![
            issue(
                HIG_TAP_TARGET_TOO_SMALL,
                "warning",
                "btn_close",
                "Button 'Close' frame measures 32x32pt",
            ),
            issue(
                VIEWPORT_OVERFLOW,
                "error",
                "btn_checkout",
                "Element btn_checkout (360,720 80x44pt) overflows 393x852pt device viewport",
            ),
        ],
        evidence: "provided".to_string(),
        source: "uikit_view_hierarchy".to_string(),
        limitations: Vec::new(),
    };

    let layout_diff = diff_layout_audits(&base_audit, &head_audit);
    assert_eq!(layout_diff.unchanged_issues.len(), 1);
    assert_eq!(layout_diff.resolved_issues.len(), 1);
    assert_eq!(layout_diff.new_issues.len(), 1);
    assert_eq!(layout_diff.new_critical_count, 1);
    assert_eq!(layout_diff.new_issues[0].code, VIEWPORT_OVERFLOW);
    let parsed_rect = extract_issue_annotation_rect(&layout_diff.new_issues[0]).unwrap();
    assert_eq!(parsed_rect.x, 360.0);
    assert_eq!(parsed_rect.w, 80.0);

    let feel_base = FeelSnapshot {
        hitch_count: 0,
        max_hitch_ms: Some(7.4),
        p95_frame_ms: Some(8.1),
        flicker_detected: false,
        scroll_jump_detected: false,
        ..FeelSnapshot::default()
    };
    let feel_head = FeelSnapshot {
        hitch_count: 2,
        max_hitch_ms: Some(24.5),
        p95_frame_ms: Some(19.2),
        flicker_detected: true,
        flicker_count: 1,
        scroll_jump_detected: false,
        ..FeelSnapshot::default()
    };
    let feel_delta = diff_feel_metrics(Some(&feel_base), Some(&feel_head)).unwrap();
    assert!(feel_delta.regressed);
    assert_eq!(feel_delta.hitch_count_delta, 2);
    assert!(feel_delta.new_flicker_regression);
    assert!(diff_feel_metrics(Some(&feel_base), None).is_none());

    let base_xray_json = serde_json::json!({
        "uncompressed_bytes": 10_000_000u64,
        "compressed_bytes": 4_500_000u64,
        "categories": [
            ["Mach-O Binaries", 6_000_000u64],
            ["Asset Catalogs (CAR)", 4_000_000u64]
        ],
        "binaries": [
            { "relative_path": "MyApp", "total_file_bytes": 6_000_000u64 }
        ]
    });
    let head_xray_json = serde_json::json!({
        "uncompressed_bytes": 10_750_000u64,
        "compressed_bytes": 4_900_000u64,
        "categories": [
            ["Mach-O Binaries", 6_250_000u64],
            ["Asset Catalogs (CAR)", 4_500_000u64]
        ],
        "binaries": [
            { "relative_path": "MyApp", "total_file_bytes": 6_250_000u64 }
        ]
    });
    let size_base = BinarySizeSnapshot::from_xray_json(&base_xray_json).unwrap();
    let size_head = BinarySizeSnapshot::from_xray_json(&head_xray_json).unwrap();
    let size_delta = diff_binary_sizes(Some(&size_base), Some(&size_head)).unwrap();
    assert_eq!(size_delta.bundle_delta_bytes, 750_000);
    assert_eq!(size_delta.executable_delta_bytes, 250_000);
    assert_eq!(
        size_delta.top_growing_components[0].name,
        "Asset Catalogs (CAR)"
    );

    let base_png = solid_png(32, 32, [250, 250, 250, 255]);
    let head_png = paint_box_png(
        32,
        32,
        [250, 250, 250, 255],
        (4, 4, 8, 8),
        [20, 20, 20, 255],
    );
    let visual = compare_png_frames(&base_png, &head_png, &PixelDiffOptions::default()).unwrap();

    let report = assemble_diff_ui_report(DiffUiAssembleInput {
        base_ref: "main".to_string(),
        head_ref: "feat/checkout".to_string(),
        base_commit: Some("111111112222".to_string()),
        head_commit: Some("aaaaaaaabbbb".to_string()),
        states: vec![DiffUiStateInput {
            state_id: "standard_light".to_string(),
            label: "Standard Light".to_string(),
            visual,
            layout: Some(layout_diff),
        }],
        missing_in_head: Vec::new(),
        added_in_head: Vec::new(),
        feel_base: Some(feel_base),
        feel_head: Some(feel_head),
        size_base: Some(size_base),
        size_head: Some(size_head),
        budgets: DiffUiBudgets::default(),
    })
    .unwrap();

    assert_eq!(report.verdict, DiffUiVerdict::Fail);
    assert_eq!(report.total_new_critical_issues, 1);

    let md = render_diff_ui_markdown(&report, Some("artifacts/diff-ui-matrix.png"));
    assert!(md.contains("## XCLoom UI Regression Report: FAIL"));
    assert!(md.contains("`main..feat/checkout`"));
    assert!(md.contains("![UI visual diff](artifacts/diff-ui-matrix.png)"));
    assert!(md.contains("VIEWPORT_OVERFLOW"));
    assert!(md.contains("Asset Catalogs (CAR)"));
    assert!(md.contains("### Runtime Feel"));
    assert!(md.contains("### Binary Size"));
}

#[test]
fn verdict_distinguishes_pass_warn_and_budget_failures_and_rejects_empty_states() {
    let base_png = solid_png(20, 20, [255, 255, 255, 255]);
    let identical = compare_png_frames(&base_png, &base_png, &PixelDiffOptions::default()).unwrap();

    // Empty states must error rather than fabricating a Pass verdict.
    let empty_err = assemble_diff_ui_report(DiffUiAssembleInput {
        base_ref: "main".to_string(),
        head_ref: "HEAD".to_string(),
        base_commit: None,
        head_commit: None,
        states: Vec::new(),
        missing_in_head: Vec::new(),
        added_in_head: Vec::new(),
        feel_base: None,
        feel_head: None,
        size_base: None,
        size_head: None,
        budgets: DiffUiBudgets::default(),
    });
    assert!(empty_err.is_err());

    // Clean identical state passes.
    let pass = assemble_diff_ui_report(DiffUiAssembleInput {
        base_ref: "main".to_string(),
        head_ref: "HEAD".to_string(),
        base_commit: None,
        head_commit: None,
        states: vec![DiffUiStateInput {
            state_id: "light".to_string(),
            label: "Standard Light".to_string(),
            visual: identical.clone(),
            layout: None,
        }],
        missing_in_head: Vec::new(),
        added_in_head: Vec::new(),
        feel_base: None,
        feel_head: None,
        size_base: None,
        size_head: None,
        budgets: DiffUiBudgets::default(),
    })
    .unwrap();
    assert_eq!(pass.verdict, DiffUiVerdict::Pass);

    // Localized pixel diff exceeding warn_changed_percent produces Warn; exceeding
    // max_changed_percent or max_bundle_growth_bytes produces Fail.
    let edited_png = paint_box_png(20, 20, [255, 255, 255, 255], (0, 0, 10, 10), [0, 0, 0, 255]);
    let changed = compare_png_frames(&base_png, &edited_png, &PixelDiffOptions::default()).unwrap();
    assert!((changed.changed_percent - 25.0).abs() < 1e-9);

    let warn = assemble_diff_ui_report(DiffUiAssembleInput {
        base_ref: "main".to_string(),
        head_ref: "HEAD".to_string(),
        base_commit: None,
        head_commit: None,
        states: vec![DiffUiStateInput {
            state_id: "light".to_string(),
            label: "Standard Light".to_string(),
            visual: changed.clone(),
            layout: None,
        }],
        missing_in_head: Vec::new(),
        added_in_head: Vec::new(),
        feel_base: None,
        feel_head: None,
        size_base: None,
        size_head: None,
        budgets: DiffUiBudgets {
            warn_changed_percent: Some(10.0),
            ..DiffUiBudgets::default()
        },
    })
    .unwrap();
    assert_eq!(warn.verdict, DiffUiVerdict::Warn);

    let budget_fail = assemble_diff_ui_report(DiffUiAssembleInput {
        base_ref: "main".to_string(),
        head_ref: "HEAD".to_string(),
        base_commit: None,
        head_commit: None,
        states: vec![DiffUiStateInput {
            state_id: "light".to_string(),
            label: "Standard Light".to_string(),
            visual: identical,
            layout: None,
        }],
        missing_in_head: Vec::new(),
        added_in_head: Vec::new(),
        feel_base: None,
        feel_head: None,
        size_base: Some(BinarySizeSnapshot {
            total_bundle_bytes: 1_000_000,
            executable_bytes: 500_000,
            compressed_bytes: None,
            components: BTreeMap::new(),
        }),
        size_head: Some(BinarySizeSnapshot {
            total_bundle_bytes: 1_500_000,
            executable_bytes: 600_000,
            compressed_bytes: None,
            components: BTreeMap::new(),
        }),
        budgets: DiffUiBudgets {
            max_bundle_growth_bytes: Some(200_000),
            ..DiffUiBudgets::default()
        },
    })
    .unwrap();
    assert_eq!(budget_fail.verdict, DiffUiVerdict::Fail);
    assert!(budget_fail
        .fail_reasons
        .iter()
        .any(|r| r.contains("binary size")));
}

#[test]
fn default_pixel_budget_fails_total_visual_change_and_missing_states_fail_closed() {
    let white_png = solid_png(20, 20, [255, 255, 255, 255]);
    let black_png = solid_png(20, 20, [0, 0, 0, 255]);
    let total_diff =
        compare_png_frames(&white_png, &black_png, &PixelDiffOptions::default()).unwrap();
    assert!((total_diff.changed_percent - 100.0).abs() < 1e-9);

    // G1: 100% pixel diff with default budgets MUST fail (never Pass).
    let failed = assemble_diff_ui_report(DiffUiAssembleInput {
        base_ref: "main".to_string(),
        head_ref: "HEAD".to_string(),
        base_commit: None,
        head_commit: None,
        states: vec![DiffUiStateInput {
            state_id: "light".to_string(),
            label: "Standard Light".to_string(),
            visual: total_diff.clone(),
            layout: None,
        }],
        missing_in_head: Vec::new(),
        added_in_head: Vec::new(),
        feel_base: None,
        feel_head: None,
        size_base: None,
        size_head: None,
        budgets: DiffUiBudgets::default(),
    })
    .unwrap();
    assert_eq!(failed.verdict, DiffUiVerdict::Fail);
    assert_eq!(failed.budget_source.as_deref(), Some("default"));
    assert_eq!(
        failed.default_max_changed_percent,
        Some(DEFAULT_DIFF_UI_MAX_CHANGED_PCT)
    );
    assert!(failed
        .fail_reasons
        .iter()
        .any(|r| r.contains("exceeds default max budget")));

    // Explicit no_pixel_budget opt-out allows visual diff when desired.
    let opted_out = assemble_diff_ui_report(DiffUiAssembleInput {
        base_ref: "main".to_string(),
        head_ref: "HEAD".to_string(),
        base_commit: None,
        head_commit: None,
        states: vec![DiffUiStateInput {
            state_id: "light".to_string(),
            label: "Standard Light".to_string(),
            visual: total_diff,
            layout: None,
        }],
        missing_in_head: Vec::new(),
        added_in_head: Vec::new(),
        feel_base: None,
        feel_head: None,
        size_base: None,
        size_head: None,
        budgets: DiffUiBudgets {
            no_pixel_budget: true,
            ..DiffUiBudgets::default()
        },
    })
    .unwrap();
    assert_eq!(opted_out.verdict, DiffUiVerdict::Pass);
    assert_eq!(opted_out.budget_source.as_deref(), Some("disabled"));

    // G2: missing baseline states in head MUST fail closed even when matched states are identical.
    let identical =
        compare_png_frames(&white_png, &white_png, &PixelDiffOptions::default()).unwrap();
    let missing = assemble_diff_ui_report(DiffUiAssembleInput {
        base_ref: "main".to_string(),
        head_ref: "HEAD".to_string(),
        base_commit: None,
        head_commit: None,
        states: vec![DiffUiStateInput {
            state_id: "light".to_string(),
            label: "Standard Light".to_string(),
            visual: identical.clone(),
            layout: None,
        }],
        missing_in_head: vec!["dark_standard".to_string(), "compact_se".to_string()],
        added_in_head: vec!["rtl".to_string()],
        feel_base: None,
        feel_head: None,
        size_base: None,
        size_head: None,
        budgets: DiffUiBudgets::default(),
    })
    .unwrap();
    assert_eq!(missing.verdict, DiffUiVerdict::Fail);
    assert_eq!(
        missing.missing_in_head,
        vec!["compact_se".to_string(), "dark_standard".to_string()]
    );
    assert_eq!(missing.added_in_head, vec!["rtl".to_string()]);
    assert!(missing
        .fail_reasons
        .iter()
        .any(|r| r.contains("compact_se") && r.contains("dark_standard")));

    // Added states alone (with zero missing states) are informative and still pass.
    let added_only = assemble_diff_ui_report(DiffUiAssembleInput {
        base_ref: "main".to_string(),
        head_ref: "HEAD".to_string(),
        base_commit: None,
        head_commit: None,
        states: vec![DiffUiStateInput {
            state_id: "light".to_string(),
            label: "Standard Light".to_string(),
            visual: identical,
            layout: None,
        }],
        missing_in_head: Vec::new(),
        added_in_head: vec!["rtl".to_string()],
        feel_base: None,
        feel_head: None,
        size_base: None,
        size_head: None,
        budgets: DiffUiBudgets::default(),
    })
    .unwrap();
    assert_eq!(added_only.verdict, DiffUiVerdict::Pass);
    assert_eq!(added_only.added_in_head, vec!["rtl".to_string()]);
}

#[test]
fn worktree_pair_checkout_range_resolves_three_dot_merge_base() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let scratch = tmp.path().join("scratch");
    fs::create_dir_all(&repo).unwrap();

    init_fast_git_repo(
        &repo,
        "main",
        concat!(
            "commit refs/heads/main\n",
            "mark :1\n",
            "committer Test Author <test@local.invalid> 1700000001 +0000\n",
            "data 6\ncommon\n",
            "M 100644 inline App.swift\n",
            "data 20\nlet step = \"common\"\n\n",
            "commit refs/heads/feat/ui\n",
            "mark :2\n",
            "committer Test Author <test@local.invalid> 1700000002 +0000\n",
            "data 4\nfeat\n",
            "from :1\n",
            "M 100644 inline App.swift\n",
            "data 18\nlet step = \"feat\"\n\n",
            "commit refs/heads/main\n",
            "mark :3\n",
            "committer Test Author <test@local.invalid> 1700000003 +0000\n",
            "data 12\nmain-advance\n",
            "from :1\n",
            "M 100644 inline MainOnly.swift\n",
            "data 20\nlet mainOnly = true\n\n",
        ),
    );
    let common_sha = run_git_ok(&repo, &["rev-parse", "main~1"]);

    let range = parse_diff_ui_range("main...feat/ui").unwrap();
    let pair = DiffUiWorktreePair::checkout_range(&repo, &range, &scratch).unwrap();
    assert_eq!(pair.base_commit(), common_sha);
    assert!(!pair.base_path().join("MainOnly.swift").exists());
    assert_eq!(
        fs::read_to_string(pair.head_path().join("App.swift")).unwrap(),
        "let step = \"feat\"\n"
    );
}
