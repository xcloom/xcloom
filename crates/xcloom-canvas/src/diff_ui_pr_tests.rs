use super::*;
use crate::diff_ui::{
    assemble_diff_ui_report, compare_png_frames_with_masks, diff_layout_audits, BinarySizeSnapshot,
    DiffUiAssembleInput, DiffUiBudgets, DiffUiStateInput, FeelSnapshot, PixelDiffOptions,
};
use crate::diff_ui_baseline::{expand_baseline_preset, PRESET_IOS_STATUS_BAR};
use crate::layout_audit::{LayoutAuditIssue, LayoutAuditReport, VIEWPORT_OVERFLOW};
use std::cell::RefCell;
use std::collections::VecDeque;
use xcloom_sim::png_diff::{encode_png_rgba, RgbaImage};

struct RecordedCall {
    args: Vec<String>,
    body_file_contents: Option<String>,
    body_file_path: Option<PathBuf>,
}

struct ScriptedGhTransport {
    responses: RefCell<VecDeque<Result<GhCliOutput>>>,
    calls: RefCell<Vec<RecordedCall>>,
}

impl ScriptedGhTransport {
    fn new(responses: Vec<Result<GhCliOutput>>) -> Self {
        Self {
            responses: RefCell::new(VecDeque::from(responses)),
            calls: RefCell::new(Vec::new()),
        }
    }
}

impl GhCliTransport for ScriptedGhTransport {
    fn exec(&self, args: &[String], _cwd: Option<&Path>) -> Result<GhCliOutput> {
        let mut body_file_contents = None;
        let mut body_file_path = None;
        for arg in args {
            if let Some(path_str) = arg.strip_prefix("body=@") {
                let p = PathBuf::from(path_str);
                body_file_contents = Some(fs::read_to_string(&p).unwrap());
                body_file_path = Some(p);
            }
        }
        self.calls.borrow_mut().push(RecordedCall {
            args: args.to_vec(),
            body_file_contents,
            body_file_path,
        });
        self.responses
            .borrow_mut()
            .pop_front()
            .expect("unexpected extra gh invocation")
    }
}

fn ok_out(stdout: &str) -> Result<GhCliOutput> {
    Ok(GhCliOutput {
        success: true,
        exit_code: Some(0),
        stdout: stdout.to_string(),
        stderr: String::new(),
    })
}

fn err_out(code: i32, stderr: &str) -> Result<GhCliOutput> {
    Ok(GhCliOutput {
        success: false,
        exit_code: Some(code),
        stdout: String::new(),
        stderr: stderr.to_string(),
    })
}

fn build_fixture_report() -> DiffUiReport {
    let base_img = RgbaImage {
        width: 40,
        height: 40,
        pixels: [240u8, 240, 240, 255].repeat(40 * 40),
    };
    let mut head_img = base_img.clone();
    // Change a 4x4 block in the content area.
    for y in 12..16usize {
        for x in 10..14usize {
            let p = (y * 40 + x) * 4;
            head_img.pixels[p..p + 4].copy_from_slice(&[30, 30, 30, 255]);
        }
    }
    let base_png = encode_png_rgba(&base_img).unwrap();
    let head_png = encode_png_rgba(&head_img).unwrap();

    let status_masks = expand_baseline_preset(PRESET_IOS_STATUS_BAR).unwrap();
    let visual = compare_png_frames_with_masks(
        &base_png,
        &head_png,
        &PixelDiffOptions::default(),
        &status_masks,
    )
    .unwrap();

    let base_layout = LayoutAuditReport {
        node_id: "base".to_string(),
        viewport_width_pt: 393.0,
        viewport_height_pt: 852.0,
        passed: true,
        score: 100,
        issues: Vec::new(),
        evidence: "provided".to_string(),
        source: "uikit_view_hierarchy".to_string(),
        limitations: Vec::new(),
    };
    let head_layout = LayoutAuditReport {
        node_id: "head".to_string(),
        viewport_width_pt: 393.0,
        viewport_height_pt: 852.0,
        passed: false,
        score: 82,
        issues: vec![LayoutAuditIssue {
            code: VIEWPORT_OVERFLOW.to_string(),
            severity: "error".to_string(),
            element_id: Some("btn_checkout".to_string()),
            related_element_id: None,
            message: "Element btn_checkout (360,720 80x44pt) overflows 393x852pt viewport"
                .to_string(),
            suggestion: "Constrain trailing edge to safe area".to_string(),
        }],
        evidence: "provided".to_string(),
        source: "uikit_view_hierarchy".to_string(),
        limitations: Vec::new(),
    };
    let layout_diff = diff_layout_audits(&base_layout, &head_layout);

    let mut base_components = BTreeMap::new();
    base_components.insert("Mach-O Binaries".to_string(), 6_000_000);
    base_components.insert("Asset Catalogs (CAR)".to_string(), 4_000_000);
    let mut head_components = BTreeMap::new();
    head_components.insert("Mach-O Binaries".to_string(), 6_250_000);
    head_components.insert("Asset Catalogs (CAR)".to_string(), 4_500_000);

    assemble_diff_ui_report(DiffUiAssembleInput {
        base_ref: "main".to_string(),
        head_ref: "feat/checkout-card".to_string(),
        base_commit: Some("1111111122223333".to_string()),
        head_commit: Some("aaaaaaaabbbbcccc".to_string()),
        states: vec![DiffUiStateInput {
            state_id: "standard_light".to_string(),
            label: "Standard Light".to_string(),
            visual,
            layout: Some(layout_diff),
        }],
        missing_in_head: Vec::new(),
        added_in_head: Vec::new(),
        feel_base: Some(FeelSnapshot {
            hitch_count: 0,
            max_hitch_ms: Some(7.2),
            p95_frame_ms: Some(8.0),
            ..FeelSnapshot::default()
        }),
        feel_head: Some(FeelSnapshot {
            hitch_count: 2,
            max_hitch_ms: Some(24.5),
            p95_frame_ms: Some(18.6),
            flicker_detected: true,
            flicker_count: 1,
            ..FeelSnapshot::default()
        }),
        size_base: Some(BinarySizeSnapshot {
            total_bundle_bytes: 10_000_000,
            executable_bytes: 6_000_000,
            compressed_bytes: Some(4_500_000),
            components: base_components,
        }),
        size_head: Some(BinarySizeSnapshot {
            total_bundle_bytes: 10_750_000,
            executable_bytes: 6_250_000,
            compressed_bytes: Some(4_900_000),
            components: head_components,
        }),
        budgets: DiffUiBudgets {
            max_bundle_growth_bytes: Some(512 * 1024),
            ..DiffUiBudgets::default()
        },
    })
    .unwrap()
}

#[test]
fn validate_gh_repo_accepts_valid_and_rejects_malicious_slugs() {
    for ok in ["acme/ios-app", "my_org/App.iOS", "a1/b2-c3.d4"] {
        assert!(
            validate_gh_repo(ok).is_ok(),
            "expected valid repo '{ok}' to pass"
        );
    }
    for bad in [
        "",
        "noslash",
        "a/b/c",
        "-owner/repo",
        "owner/-repo",
        "../repo",
        "owner/..",
        "owner/repo;id",
        "owner/repo$(whoami)",
        "owner/repo name",
        "owner/.hidden",
        "owner/trailing.",
    ] {
        assert!(
            validate_gh_repo(bad).is_err(),
            "expected invalid repo '{bad}' to be rejected"
        );
    }
}

#[test]
fn render_pr_comment_body_is_scannable_calm_and_emoji_free() {
    let report = build_fixture_report();
    let mut state_urls = BTreeMap::new();
    state_urls.insert(
        "standard_light".to_string(),
        "https://ci.invalid/artifacts/standard_light.diff.png".to_string(),
    );
    let body = render_pr_comment_body(
        &report,
        &PrCommentRenderOptions {
            scheme: Some("FoodTruck".to_string()),
            composite_image_url: Some("https://ci.invalid/artifacts/diff-matrix.png".to_string()),
            state_image_urls: state_urls,
            baseline_config_path: Some(".xcloom-ui-baseline.json".to_string()),
            repro_command: None,
            run_url: Some("https://github.com/acme/foodtruck/actions/runs/42".to_string()),
        },
    );

    assert!(body.starts_with(DIFF_UI_PR_COMMENT_MARKER));
    assert!(body.contains("<!-- xcloom-diff-ui-card:v1:scheme=FoodTruck -->"));
    assert!(body.contains("## XCLoom UI Diff (FoodTruck): `FAIL`"));
    assert!(body.contains("`main..feat/checkout-card` (`11111111` -> `aaaaaaaa`)"));
    assert!(body.contains("ios-status-bar"));
    assert!(body.contains("![UI visual diff matrix](https://ci.invalid/artifacts/diff-matrix.png)"));
    assert!(body.contains("<details>"));
    assert!(body.contains("</details>"));
    assert!(body.contains("VIEWPORT_OVERFLOW"));
    assert!(body.contains("Asset Catalogs (CAR)"));
    assert!(body.contains(
        "xcloom diff-ui main..feat/checkout-card --scheme FoodTruck --baseline-config .xcloom-ui-baseline.json"
    ));

    // Zero decorative emojis or theatrical em-dash chains.
    assert!(
        !body.chars().any(|c| (c as u32) >= 0x1F300),
        "PR card must contain zero decorative emojis"
    );
    assert!(
        !body.contains('\u{2014}') && !body.contains("--\n"),
        "PR card must avoid theatrical em-dash chains"
    );
}

#[test]
fn marker_matching_scopes_schemes_without_colliding() {
    let comments = vec![
        ExistingPrComment {
            id: 101,
            body: "Regular reviewer comment".to_string(),
            html_url: None,
        },
        ExistingPrComment {
            id: 102,
            body: format!(
                "{DIFF_UI_PR_COMMENT_MARKER}\n<!-- xcloom-diff-ui-card:v1:scheme=Widget -->\nWidget card"
            ),
            html_url: Some("https://github.com/acme/app/pull/7#issuecomment-102".to_string()),
        },
        ExistingPrComment {
            id: 103,
            body: format!("{DIFF_UI_PR_COMMENT_MARKER}\nDefault card"),
            html_url: Some("https://github.com/acme/app/pull/7#issuecomment-103".to_string()),
        },
    ];

    let widget = find_matching_pr_comment(&comments, Some("Widget"))
        .unwrap()
        .unwrap();
    assert_eq!(widget.id, 102);

    let app_missing = find_matching_pr_comment(&comments, Some("MainApp")).unwrap();
    assert!(app_missing.is_none());

    let unscoped = find_matching_pr_comment(&comments, None).unwrap().unwrap();
    assert_eq!(unscoped.id, 103);
}

#[test]
fn upsert_patches_existing_comment_and_cleans_up_temp_file() {
    let report = build_fixture_report();
    let body = render_pr_comment_body(
        &report,
        &PrCommentRenderOptions {
            scheme: Some("FoodTruck".to_string()),
            ..PrCommentRenderOptions::default()
        },
    );

    // Multi-page concatenated arrays emitted by `gh api --paginate`.
    let page1 = serde_json::json!([
        { "id": 11, "body": "LGTM", "html_url": "https://github.com/acme/app/pull/42#issuecomment-11" }
    ]);
    let page2 = serde_json::json!([
        {
            "id": 77,
            "body": format!("{DIFF_UI_PR_COMMENT_MARKER}\n<!-- xcloom-diff-ui-card:v1:scheme=FoodTruck -->\nOld card"),
            "html_url": "https://github.com/acme/app/pull/42#issuecomment-77"
        }
    ]);
    let paginated_stdout = format!("{page1}\n{page2}");
    let patch_resp = serde_json::json!({
        "id": 77,
        "html_url": "https://github.com/acme/app/pull/42#issuecomment-77"
    })
    .to_string();

    let transport = ScriptedGhTransport::new(vec![ok_out(&paginated_stdout), ok_out(&patch_resp)]);
    let res = upsert_github_pr_comment_with_transport(
        &PrCommentUpsertOptions {
            pr_number: 42,
            gh_repo: Some("acme/app".to_string()),
            scheme: Some("FoodTruck".to_string()),
            body: body.clone(),
            dry_run: false,
            repo_dir: None,
        },
        &transport,
    )
    .unwrap();

    assert_eq!(res.action, PrCommentUpsertAction::Updated);
    assert_eq!(res.action.as_str(), "updated");
    assert_eq!(res.comment_id, Some(77));
    assert_eq!(
        res.comment_url.as_deref(),
        Some("https://github.com/acme/app/pull/42#issuecomment-77")
    );

    let calls = transport.calls.borrow();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[0].args,
        vec!["api", "repos/acme/app/issues/42/comments", "--paginate"]
    );
    assert_eq!(calls[1].args[0], "api");
    assert_eq!(calls[1].args[1], "-X");
    assert_eq!(calls[1].args[2], "PATCH");
    assert_eq!(calls[1].args[3], "repos/acme/app/issues/comments/77");
    assert_eq!(calls[1].args[4], "-F");
    assert_eq!(calls[1].body_file_contents.as_deref(), Some(body.as_str()));
    // Temp payload file must be removed after upsert finishes.
    assert!(!calls[1].body_file_path.as_ref().unwrap().exists());
}

#[test]
fn upsert_creates_new_comment_with_auto_resolved_repo() {
    let report = build_fixture_report();
    let body = render_pr_comment_body(&report, &PrCommentRenderOptions::default());

    let post_resp = serde_json::json!({
        "id": 205,
        "html_url": "https://github.com/acme/ios/pull/9#issuecomment-205"
    })
    .to_string();

    let transport =
        ScriptedGhTransport::new(vec![ok_out("acme/ios\n"), ok_out("[]"), ok_out(&post_resp)]);

    let res = upsert_github_pr_comment_with_transport(
        &PrCommentUpsertOptions {
            pr_number: 9,
            gh_repo: None,
            scheme: None,
            body: body.clone(),
            dry_run: false,
            repo_dir: None,
        },
        &transport,
    )
    .unwrap();

    assert_eq!(res.action, PrCommentUpsertAction::Created);
    assert_eq!(res.action.as_str(), "created");
    assert_eq!(res.gh_repo.as_deref(), Some("acme/ios"));
    assert_eq!(res.comment_id, Some(205));

    let calls = transport.calls.borrow();
    assert_eq!(calls.len(), 3);
    assert_eq!(
        calls[0].args,
        vec![
            "repo",
            "view",
            "--json",
            "nameWithOwner",
            "-q",
            ".nameWithOwner"
        ]
    );
    assert_eq!(calls[2].args[2], "POST");
    assert_eq!(calls[2].args[3], "repos/acme/ios/issues/9/comments");
    assert_eq!(calls[2].body_file_contents.as_deref(), Some(body.as_str()));
}

#[test]
fn upsert_dry_run_never_invokes_gh_and_validation_rejects_bad_inputs() {
    let report = build_fixture_report();
    let body = render_pr_comment_body(&report, &PrCommentRenderOptions::default());

    let transport = ScriptedGhTransport::new(Vec::new());
    let dry = upsert_github_pr_comment_with_transport(
        &PrCommentUpsertOptions {
            pr_number: 18,
            gh_repo: Some("acme/ios".to_string()),
            scheme: None,
            body: body.clone(),
            dry_run: true,
            repo_dir: None,
        },
        &transport,
    )
    .unwrap();
    assert_eq!(dry.action, PrCommentUpsertAction::DryRun);
    assert!(dry.dry_run);
    assert_eq!(dry.planned_endpoint, "repos/acme/ios/issues/18/comments");
    assert_eq!(dry.body, body);
    assert!(transport.calls.borrow().is_empty());

    // PR number 0 rejected.
    assert!(upsert_github_pr_comment_with_transport(
        &PrCommentUpsertOptions {
            pr_number: 0,
            gh_repo: Some("acme/ios".to_string()),
            scheme: None,
            body: body.clone(),
            dry_run: true,
            repo_dir: None,
        },
        &transport,
    )
    .is_err());

    // Invalid repo rejected.
    assert!(upsert_github_pr_comment_with_transport(
        &PrCommentUpsertOptions {
            pr_number: 18,
            gh_repo: Some("-evil/repo".to_string()),
            scheme: None,
            body: body.clone(),
            dry_run: true,
            repo_dir: None,
        },
        &transport,
    )
    .is_err());

    // Unauthenticated gh surfaces actionable auth hint.
    let unauth = ScriptedGhTransport::new(vec![err_out(
        1,
        "gh: To use GitHub CLI in a GitHub Actions workflow, set GH_TOKEN or run gh auth login",
    )]);
    let err = upsert_github_pr_comment_with_transport(
        &PrCommentUpsertOptions {
            pr_number: 18,
            gh_repo: Some("acme/ios".to_string()),
            scheme: None,
            body,
            dry_run: false,
            repo_dir: None,
        },
        &unauth,
    )
    .unwrap_err();
    assert!(err.to_string().contains("gh auth login"));
}

#[test]
fn pr_comment_scheme_validation_marker_auto_prepend_and_pass_card() {
    assert!(validate_pr_scheme_name("FoodTruck").is_ok());
    assert!(validate_pr_scheme_name("My App iOS").is_ok());
    assert!(validate_pr_scheme_name("").is_err());
    assert!(validate_pr_scheme_name("bad-->inject").is_err());
    assert!(validate_pr_scheme_name("bad<tag>").is_err());

    // Custom body without marker gets the idempotent marker prepended automatically.
    let transport = ScriptedGhTransport::new(Vec::new());
    let dry = upsert_github_pr_comment_with_transport(
        &PrCommentUpsertOptions {
            pr_number: 5,
            gh_repo: Some("acme/app".to_string()),
            scheme: Some("Widget".to_string()),
            body: "## Custom body".to_string(),
            dry_run: true,
            repo_dir: None,
        },
        &transport,
    )
    .unwrap();
    assert!(dry.body.contains(DIFF_UI_PR_COMMENT_MARKER));
    assert!(dry
        .body
        .contains("<!-- xcloom-diff-ui-card:v1:scheme=Widget -->"));
    assert!(dry.body.ends_with("## Custom body"));

    // Clean PASS report renders concise green card without blocking/warning headings.
    let clean_img = RgbaImage {
        width: 32,
        height: 32,
        pixels: [255u8, 255, 255, 255].repeat(32 * 32),
    };
    let png = encode_png_rgba(&clean_img).unwrap();
    let visual =
        compare_png_frames_with_masks(&png, &png, &PixelDiffOptions::default(), &[]).unwrap();
    let pass_report = assemble_diff_ui_report(DiffUiAssembleInput {
        base_ref: "main".to_string(),
        head_ref: "feat/clean".to_string(),
        base_commit: Some("0123456789abcdef".to_string()),
        head_commit: Some("fedcba9876543210".to_string()),
        states: vec![DiffUiStateInput {
            state_id: "standard_light".to_string(),
            label: "Standard Light".to_string(),
            visual,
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

    let md = render_pr_comment_body(&pass_report, &PrCommentRenderOptions::default());
    assert!(md.starts_with(DIFF_UI_PR_COMMENT_MARKER));
    assert!(md.contains("## XCLoom UI Diff: `PASS`"));
    assert!(!md.contains("### Blocking Regressions"));
    assert!(!md.contains("### Warnings"));
    assert!(md.contains("0.00% diff"));
    assert!(!md.chars().any(|c| (c as u32) >= 0x1F300));
}
