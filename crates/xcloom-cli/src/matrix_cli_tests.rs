use super::capture::{format_visible_tree_hints, tree_contains_selector};
use super::types::{merge_partitioned_cells, partition_matrix_cells, MatrixSimulatorInfo};
use super::*;
use serde_json::json;
use xcloom_sim::png_diff::{decode_png_rgba, encode_png_rgba, RgbaImage};
use xcloom_sim::{
    plan_parallel_matrix, MatrixCapturePolicy, MatrixCellSpec, MatrixLayoutFinding,
    MatrixRawCellCapture, MatrixRect, ParallelMatrixPlanInput, SettleMode, COMPACT_DEVICE_CLASS,
    DEFAULT_MAX_EFFECTIVE_WEIGHT, DEFAULT_MAX_HOST_LOAD, STOCK_EFFECTIVE_WEIGHT,
};

fn solid_png(width: u32, height: u32, rgba: [u8; 4]) -> Vec<u8> {
    let img = RgbaImage {
        width,
        height,
        pixels: rgba.repeat((width as usize) * (height as usize)),
    };
    encode_png_rgba(&img).expect("encode test PNG")
}

#[test]
fn default_states_cover_light_dark_compact_and_ax_xxxl() {
    let cells = parse_matrix_states(None).unwrap();
    assert_eq!(cells.len(), 4);
    assert_eq!(cells[0].label, "Light");
    assert!(
        cells[0].uses_native_viewport(),
        "standard cells follow the simulator window size instead of a fixed 393x852"
    );
    assert_eq!(cells[1].label, "Dark");
    assert_eq!(cells[1].style, "dark");
    assert_eq!(cells[2].label, "Compact SE");
    assert!(cells[2].uses_native_viewport());
    assert_eq!(cells[2].device_class.as_deref(), Some(COMPACT_DEVICE_CLASS));
    assert_eq!(cells[3].label, "Dark + AX-XXXL");
    assert_eq!(cells[3].dynamic_type, "ax_xxxl");
    assert!(cells[3].uses_native_viewport());
}

#[test]
fn partition_and_merge_matrix_cells_preserves_order_and_offscreen_fallback() {
    let cells = parse_matrix_states(None).unwrap();
    let (main_sep, compact_sep) = partition_matrix_cells(&cells, true, false);
    assert_eq!(
        main_sep
            .iter()
            .map(|(i, c)| (*i, c.id.as_str()))
            .collect::<Vec<_>>(),
        vec![
            (0, "light_standard"),
            (1, "dark_standard"),
            (3, "dark_ax_xxxl")
        ]
    );
    assert_eq!(
        compact_sep
            .iter()
            .map(|(i, c)| (*i, c.id.as_str()))
            .collect::<Vec<_>>(),
        vec![(2, "compact_se")]
    );

    let dummy_cap = |c: &MatrixCellSpec| MatrixRawCellCapture {
        id: c.id.clone(),
        label: c.label.clone(),
        width_pt: 375,
        height_pt: 667,
        style: c.style.clone(),
        dynamic_type: c.dynamic_type.clone(),
        direction: c.direction.clone(),
        png_bytes: Vec::new(),
        counts: Default::default(),
        findings: Vec::new(),
        capture: MatrixCellCapture::Screen,
        settled: Some(true),
    };
    let merged = merge_partitioned_cells(
        cells.len(),
        main_sep.iter().map(|(i, c)| (*i, dummy_cap(c))).collect(),
        compact_sep
            .iter()
            .map(|(i, c)| (*i, dummy_cap(c)))
            .collect(),
    )
    .unwrap();
    let ids: Vec<&str> = merged.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "light_standard",
            "dark_standard",
            "compact_se",
            "dark_ax_xxxl"
        ]
    );

    // Offscreen fallback keeps compact on the main simulator with explicit 375x667 viewport.
    let (main_off, compact_off) = partition_matrix_cells(&cells, false, true);
    assert!(compact_off.is_empty());
    assert_eq!(main_off.len(), 4);
    assert_eq!(
        (main_off[2].1.width_pt, main_off[2].1.height_pt),
        (375, 667)
    );
    assert_eq!(main_off[2].1.label, "Compact 375x667");
}

#[test]
fn duo_tokens_select_single_cells_including_standard_dark_unfolded() {
    let cells =
        parse_matrix_states(Some("duo-cover-dark,duo_unfolded_dark,duo-unfolded-rtl")).unwrap();
    let ids: Vec<&str> = cells.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(
        ids,
        ["duo_cover_dark", "duo_unfolded_dark", "duo_unfolded_rtl"]
    );
    assert_eq!(cells[1].dynamic_type, "large");
    let duo = parse_matrix_states(Some("duo")).unwrap();
    assert!(duo.iter().any(|c| c.id == "duo_unfolded_dark"));
    let err = parse_matrix_states(Some("duo-unfolded-sepia")).unwrap_err();
    assert!(err.to_string().contains("duo-unfolded-dark"), "{err}");
}

#[test]
fn custom_states_support_rtl_dedup_duo_and_reject_over_four_or_unknown() {
    let rtl_cells = parse_matrix_states(Some("light,rtl,compact,dark-ax-xxxl")).unwrap();
    assert_eq!(rtl_cells.len(), 4);
    assert_eq!(rtl_cells[1].direction, "rtl");

    let dedup = parse_matrix_states(Some("light, LIGHT, dark")).unwrap();
    assert_eq!(dedup.len(), 2);

    let duo = parse_matrix_states(Some("duo")).unwrap();
    assert_eq!(duo.len(), 4);
    assert_eq!(duo[0].width_pt, 466);

    let too_many = parse_matrix_states(Some("light,dark,compact,dark-ax-xxxl,rtl")).unwrap_err();
    assert!(too_many.to_string().contains("at most 4"));

    let bad = parse_matrix_states(Some("light,bogus_mode")).unwrap_err();
    assert!(bad.to_string().contains("unsupported matrix state"));
}

#[test]
fn resolve_bundle_id_reads_info_plist_and_respects_override() {
    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("Demo.app");
    fs::create_dir_all(&app).unwrap();
    fs::write(
            app.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>dev.xcloom.sample</string>
</dict></plist>"#,
        )
        .unwrap();

    assert_eq!(
        resolve_app_bundle_id(&app, None).unwrap(),
        "dev.xcloom.sample"
    );
    assert_eq!(
        resolve_app_bundle_id(&app, Some("dev.xcloom.override")).unwrap(),
        "dev.xcloom.override"
    );
}

#[test]
fn persist_standalone_matrix_output_reuses_canvas_compositor_and_draws_red_box() {
    let td = tempfile::tempdir().unwrap();
    let out_dir = td.path().join("custom-out");
    let raw_cells = vec![
        MatrixRawCellCapture {
            id: "light_standard".into(),
            label: "Light 393x852".into(),
            width_pt: 80,
            height_pt: 80,
            style: "light".into(),
            dynamic_type: "large".into(),
            direction: "ltr".into(),
            png_bytes: solid_png(80, 80, [240, 240, 240, 255]),
            counts: xcloom_sim::MatrixElementCounts {
                elements_count: 4,
                text_elements_count: 2,
                ..Default::default()
            },
            findings: vec![],
            capture: MatrixCellCapture::Screen,
            settled: Some(true),
        },
        MatrixRawCellCapture {
            id: "dark_ax_xxxl".into(),
            label: "Dark + AX-XXXL".into(),
            width_pt: 80,
            height_pt: 80,
            style: "dark".into(),
            dynamic_type: "ax_xxxl".into(),
            direction: "ltr".into(),
            png_bytes: solid_png(80, 80, [20, 22, 28, 255]),
            counts: xcloom_sim::MatrixElementCounts {
                elements_count: 4,
                text_elements_count: 4,
                truncation_unchecked_text_count: Some(3),
                ..Default::default()
            },
            findings: vec![MatrixLayoutFinding {
                code: "TEXT_TRUNCATION".into(),
                severity: "warning".into(),
                element_id: "title_lbl".into(),
                role: "UILabel".into(),
                label: "Long Title".into(),
                frame: MatrixRect {
                    x: 8.0,
                    y: 12.0,
                    w: 60.0,
                    h: 24.0,
                },
                message: "UILabel truncated".into(),
                suggestion: "Use multiline".into(),
            }],
            capture: MatrixCellCapture::Offscreen,
            settled: None,
        },
    ];

    let (resp, manifest_p) = persist_standalone_matrix_output(
        td.path(),
        Some(&out_dir),
        &raw_cells,
        true,
        Some("tap UIButton 'Go' (accessibility_id)".into()),
        SettleMode::None,
        0,
    )
    .unwrap();

    let canonical_out = fs::canonicalize(&out_dir).unwrap();
    assert_eq!(resp.total_findings_count, 1);
    assert!(resp.composite_png_path.starts_with(&canonical_out));
    assert!(resp.composite_png_path.is_file());
    assert!(manifest_p.is_file());
    let leftover_tmps: Vec<_> = fs::read_dir(&canonical_out)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "atomic manifest write must not leave .tmp files behind: {leftover_tmps:?}"
    );
    assert_eq!(resp.cells.len(), 2);
    assert!(resp.cells[0].cell_png_path.is_file());

    let decoded = decode_png_rgba(&fs::read(&resp.composite_png_path).unwrap()).unwrap();
    let red_pixels = decoded
        .pixels
        .as_chunks::<4>()
        .0
        .iter()
        .filter(|px| px[0] >= 220 && px[1] <= 80 && px[2] <= 80)
        .count();
    assert!(
        red_pixels >= 100,
        "expected red bounding box pixels in composite PNG, found {red_pixels}"
    );

    let report = MatrixCommandReport {
        ok: true,
        composite_png: resp.composite_png_path,
        manifest_json: manifest_p,
        composite_width_px: resp.composite_width_px,
        composite_height_px: resp.composite_height_px,
        elapsed_ms: 420,
        findings_count: resp.total_findings_count,
        action_performed: resp.action_performed,
        action_summary: resp.action_summary,
        bundle_id: "dev.xcloom.sample".into(),
        app_path: td.path().join("Demo.app"),
        engine: "direct".into(),
        engine_fallback_reason: None,
        simulator: MatrixSimulatorInfo {
            udid: "550E8400-E29B-41D4-A716-446655440000".into(),
            device_name: None,
            boot_backend: "xcrun_simctl_boot".into(),
            slim_plan: None,
            created_temporary: false,
            ..Default::default()
        },
        compact_simulator: None,
        parallel_plan: None,
        parallel_telemetry: None,
        device_facets: Vec::new(),
        devices_index_json: None,
        cloud_audit: None,
        content_size_sync_timed_out: false,
        cells: resp.cells,
    };
    let human = format_matrix_human_summary(&report);
    assert!(human.contains("findings: 1"));
    assert!(human.contains("TEXT_TRUNCATION"));
    assert!(
        human.contains("note: TEXT_TRUNCATION not checked for 3 element(s) showing text"),
        "{human}"
    );
    assert!(human.contains("note: TEXT_TRUNCATION coverage unknown"));
}

#[test]
fn parallel_matrix_plan_validates_bounds_and_explicit_udid_throttle() {
    let states = vec![
        "light_standard".to_string(),
        "dark_standard".to_string(),
        "compact_se".to_string(),
        "dark_ax_xxxl".to_string(),
    ];
    assert!(build_parallel_matrix_plan(0, states.clone(), None, true).is_err());
    assert!(build_parallel_matrix_plan(9, states.clone(), None, true).is_err());

    let pinned = build_parallel_matrix_plan(
        4,
        states,
        Some("550E8400-E29B-41D4-A716-446655440000"),
        true,
    )
    .unwrap();
    assert_eq!(pinned.requested_workers, 4);
    assert_eq!(pinned.actual_workers, 1);
    assert!(
        pinned
            .throttle_reason
            .as_deref()
            .is_some_and(|r| r.contains("--udid")),
        "expected explicit --udid throttle reason, got: {:?}",
        pinned.throttle_reason
    );
}

#[test]
fn mcp_matrix_confines_out_path_and_refuses_symlinks_on_artifacts() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let outside = td.path().join("outside");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&outside).unwrap();

    // Valid relative out inside repo succeeds.
    let ok = parse_mcp_matrix_options(&json!({
        "repo_dir": repo.to_string_lossy(),
        "out": "artifacts/matrix"
    }))
    .unwrap();
    assert!(ok
        .out
        .as_ref()
        .unwrap()
        .starts_with(fs::canonicalize(&repo).unwrap()));

    // Parent traversal outside repo is refused.
    let trav = parse_mcp_matrix_options(&json!({
        "repo_dir": repo.to_string_lossy(),
        "out": "../outside/matrix"
    }))
    .unwrap_err();
    assert!(format!("{trav:#}").contains("xcloom_matrix"), "{trav:#}");

    // Absolute path outside repo is refused.
    let abs_err = parse_mcp_matrix_options(&json!({
        "repo_dir": repo.to_string_lossy(),
        "out": outside.to_string_lossy()
    }))
    .unwrap_err();
    assert!(format!("{abs_err:#}").contains("confined"), "{abs_err:#}");

    // Symlinked directory inside repo pointing outside is refused.
    #[cfg(unix)]
    {
        let link_dir = repo.join("sym_out");
        std::os::unix::fs::symlink(&outside, &link_dir).unwrap();
        let sym_err = parse_mcp_matrix_options(&json!({
            "repo_dir": repo.to_string_lossy(),
            "out": "sym_out"
        }))
        .unwrap_err();
        assert!(
            format!("{sym_err:#}").contains("symlink")
                || format!("{sym_err:#}").contains("confined"),
            "{sym_err:#}"
        );

        // Symlinked composite.png or manifest.json inside explicit out dir is refused by atomic writer.
        let out_dir = repo.join("safe_out");
        fs::create_dir_all(&out_dir).unwrap();
        let victim = outside.join("victim.txt");
        fs::write(&victim, "keep").unwrap();
        std::os::unix::fs::symlink(&victim, out_dir.join("composite.png")).unwrap();
        let raw_cells = vec![MatrixRawCellCapture {
            id: "light_standard".into(),
            label: "Light 393x852".into(),
            width_pt: 20,
            height_pt: 20,
            style: "light".into(),
            dynamic_type: "large".into(),
            direction: "ltr".into(),
            png_bytes: solid_png(20, 20, [240, 240, 240, 255]),
            counts: xcloom_sim::MatrixElementCounts {
                elements_count: 1,
                ..Default::default()
            },
            findings: vec![],
            capture: MatrixCellCapture::Screen,
            settled: Some(true),
        }];
        let err = persist_standalone_matrix_output(
            &repo,
            Some(&out_dir),
            &raw_cells,
            false,
            None,
            SettleMode::None,
            0,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("symlink"), "{err:#}");
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
    }
}

#[test]
fn stock_mode_plan_counts_1_0_per_worker_and_never_exceeds_4_0_waterline() {
    let states: Vec<String> = (0..8).map(|i| format!("s{i}")).collect();
    let stock_plan = plan_parallel_matrix(&ParallelMatrixPlanInput {
        requested_parallel: 8,
        states,
        host_load_1m: 1.0,
        active_sim_effective_weight: 0.0,
        max_effective_weight: DEFAULT_MAX_EFFECTIVE_WEIGHT,
        max_host_load: DEFAULT_MAX_HOST_LOAD,
        slim_enabled: false,
    });
    assert_eq!(stock_plan.per_worker_weight, STOCK_EFFECTIVE_WEIGHT);
    assert_eq!(stock_plan.actual_workers, 4);
    assert!(stock_plan.projected_effective_weight <= DEFAULT_MAX_EFFECTIVE_WEIGHT + 1e-6);
}

#[test]
fn parse_matrix_devices_deduplicates_and_enforces_four_device_cap() {
    let parsed = parse_matrix_devices(Some("iphone-se, iphone-pro, ipad, IPHONE-SE")).unwrap();
    assert_eq!(parsed, vec!["iphone-se", "iphone-pro", "ipad"]);

    let err =
        parse_matrix_devices(Some("iphone-se,iphone-pro,iphone-air,ipad,ipad-mini")).unwrap_err();
    assert!(format!("{err:#}").contains("at most 4"), "{err:#}");
}

#[test]
fn format_visible_tree_hints_prioritizes_interactive_and_matches_wait_for() {
    let tree = json!({
        "ok": true,
        "elements": [
            {"role": "StaticText", "label": "Welcome to Demo", "identifier": "welcome_title"},
            {"role": "Button", "label": "Continue", "identifier": "onboarding_continue"},
            {"role": "Button", "label": "Skip", "identifier": ""},
            {"role": "Button", "label": "HiddenBtn", "identifier": "hidden_btn", "hidden": true}
        ]
    });
    let hints = format_visible_tree_hints(&tree, 10);
    assert!(hints.contains("[Button] \"Continue\" (id: onboarding_continue)"));
    assert!(hints.contains("[Button] \"Skip\""));
    assert!(
        !hints.contains("HiddenBtn"),
        "hidden elements must be omitted"
    );
    assert!(
        hints.find("Continue").unwrap() < hints.find("Welcome to Demo").unwrap(),
        "interactive elements should appear ahead of passive text"
    );
    assert!(tree_contains_selector(&tree, "onboarding_continue"));
    assert!(tree_contains_selector(&tree, "welcome"));
    assert!(!tree_contains_selector(&tree, "HiddenBtn"));
}

#[test]
fn repo_config_defaults_fill_unset_matrix_and_sim_options_without_overriding_cli() {
    let td = tempfile::tempdir().unwrap();
    fs::write(
            td.path().join(".xcloom.json"),
            r#"{
                "sim": { "device_type": "iphone-pro", "runtime": "27.3", "min_os": "27.0", "stock": true },
                "matrix": {
                    "devices": ["iphone-se", "iphone-pro", "ipad"],
                    "states": "light,dark",
                    "launch_args": ["-AppleLanguages", "(en)"],
                    "tap": ["Skip", "Settings"],
                    "open_url": "myapp://settings",
                    "wait_for": "settings_title",
                    "seed": "logged-in",
                    "settle_ms": 1800,
                    "capture": "screen"
                }
            }"#,
        )
        .unwrap();

    let defaults = MatrixOptions::default().with_repo_config_defaults(td.path());
    assert_eq!(defaults.devices, vec!["iphone-se", "iphone-pro", "ipad"]);
    assert_eq!(defaults.runtime.as_deref(), Some("27.3"));
    assert_eq!(defaults.min_os.as_deref(), Some("27.0"));
    assert!(defaults.stock);
    assert_eq!(defaults.states.as_deref(), Some("light,dark"));
    assert_eq!(defaults.launch_args, vec!["-AppleLanguages", "(en)"]);
    assert_eq!(defaults.effective_taps(), vec!["Skip", "Settings"]);
    assert_eq!(defaults.open_url.as_deref(), Some("myapp://settings"));
    assert_eq!(defaults.wait_for.as_deref(), Some("settings_title"));
    assert_eq!(defaults.seed.as_deref(), Some("logged-in"));
    assert_eq!(defaults.settle_ms, 1800);
    assert_eq!(defaults.capture, MatrixCapturePolicy::Screen);

    // Explicit CLI flags must always override `.xcloom.json`.
    let explicit = MatrixOptions {
        device_type: Some("iphone-duo".into()),
        states: Some("duo".into()),
        taps: vec!["Continue".into()],
        ..Default::default()
    }
    .with_repo_config_defaults(td.path());
    assert_eq!(explicit.device_type.as_deref(), Some("iphone-duo"));
    assert!(explicit.devices.is_empty());
    assert_eq!(explicit.states.as_deref(), Some("duo"));
    assert_eq!(explicit.effective_taps(), vec!["Continue"]);
}

#[test]
fn resolve_effective_sim_slim_honors_no_slim_via_canonical_helper() {
    let mut env = xcloom_test_support::EnvGuard::new();
    env.set("XCLOOM_SIM_NO_SLIM", "1");
    env.set(
        "XCLOOM_SIM_BOOT_CMD",
        "[\"/nonexistent/missing-placeholder\"]",
    );
    assert!(
            !resolve_effective_sim_slim().unwrap(),
            "XCLOOM_SIM_NO_SLIM=1 must disable slim via sim_no_slim_env_enabled even with invalid boot hook"
        );
    env.remove("XCLOOM_SIM_NO_SLIM");
    assert!(resolve_effective_sim_slim().unwrap());
}
