use super::*;
use tempfile::TempDir;

#[test]
fn default_baseline_template_parses_and_validates_cleanly() {
    let rendered = render_default_baseline_template();
    let parsed: DiffUiBaselineConfig = serde_json::from_str(&rendered).unwrap();
    parsed.validate().unwrap();
    assert_eq!(parsed.schema_version, 1);
    assert_eq!(
        parsed.presets,
        vec![
            "ios-status-bar".to_string(),
            "ios-home-indicator".to_string()
        ]
    );
    assert_eq!(
        parsed.default_pixel_threshold,
        Some(DEFAULT_PIXEL_THRESHOLD)
    );
    assert_eq!(parsed.default_max_changed_percent, Some(0.5));
    assert_eq!(parsed.max_binary_delta_bytes, Some(512 * 1024));
    assert_eq!(parsed.fail_on_new_layout_issues, Some(true));
    assert_eq!(parsed.fail_on_feel_regression, Some(true));
}

#[test]
fn preset_expansion_and_resolution_scale_across_compact_standard_and_retina() {
    let status = expand_baseline_preset(PRESET_IOS_STATUS_BAR).unwrap();
    assert_eq!(status.len(), 1);
    assert!(status[0].normalized);
    assert_eq!(status[0].y, 0.0);
    assert!((status[0].height - 0.055).abs() < 1e-9);

    let home = expand_baseline_preset(PRESET_IOS_HOME_INDICATOR).unwrap();
    assert_eq!(home.len(), 1);
    assert!(home[0].normalized);
    assert!((home[0].y - 0.975).abs() < 1e-9);
    assert!((home[0].height - 0.025).abs() < 1e-9);

    // Compact 375x667, Standard 393x852, and 3x Retina 1179x2556.
    for (w, h) in [(375u32, 667u32), (393, 852), (1179, 2556)] {
        let sr = status[0].resolve_to_pixel_rect(w, h).unwrap();
        assert_eq!(sr.x, 0);
        assert_eq!(sr.y, 0);
        assert_eq!(sr.width, w);
        assert!(sr.height >= ((f64::from(h) * 0.05) as u32));

        let hr = home[0].resolve_to_pixel_rect(w, h).unwrap();
        assert_eq!(hr.x, 0);
        assert_eq!(hr.width, w);
        assert_eq!(hr.y + hr.height, h);
    }

    assert!(expand_baseline_preset("unknown-preset").is_err());
}

#[test]
fn discover_baseline_config_handles_missing_valid_oversize_and_symlinks() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path();

    // Missing default config is Ok(None).
    assert!(discover_baseline_config(repo, None).unwrap().is_none());

    // Missing explicit config is Err.
    assert!(discover_baseline_config(repo, Some(&repo.join("missing.json"))).is_err());

    // Valid config at default path.
    let default_path = repo.join(DIFF_UI_BASELINE_FILENAME);
    fs::write(&default_path, render_default_baseline_template()).unwrap();
    let (found_path, cfg) = discover_baseline_config(repo, None).unwrap().unwrap();
    assert_eq!(found_path, default_path);
    assert_eq!(cfg.presets.len(), 2);

    // Oversized config is rejected.
    let huge_path = repo.join("huge.json");
    let huge_payload = " ".repeat((MAX_BASELINE_CONFIG_BYTES as usize) + 64);
    fs::write(&huge_path, huge_payload).unwrap();
    let huge_err = discover_baseline_config(repo, Some(&huge_path)).unwrap_err();
    assert!(
        huge_err.to_string().contains("exceeds maximum")
            || huge_err
                .to_string()
                .contains("reading diff-ui baseline config")
    );

    // Symlinked config (both explicit and default path) is rejected on Unix.
    #[cfg(unix)]
    {
        let link_path = repo.join("linked-baseline.json");
        std::os::unix::fs::symlink(&default_path, &link_path).unwrap();
        let sym_err = discover_baseline_config(repo, Some(&link_path)).unwrap_err();
        assert!(sym_err.to_string().to_ascii_lowercase().contains("symlink"));

        let dangling_repo = tmp.path().join("dangling-repo");
        fs::create_dir_all(&dangling_repo).unwrap();
        let dangling_default = dangling_repo.join(DIFF_UI_BASELINE_FILENAME);
        std::os::unix::fs::symlink(repo.join("does-not-exist.json"), &dangling_default).unwrap();
        let dangling_err = discover_baseline_config(&dangling_repo, None).unwrap_err();
        assert!(dangling_err
            .to_string()
            .to_ascii_lowercase()
            .contains("symlink"));
    }
}

#[test]
fn validation_rejects_bad_schema_and_out_of_bounds_regions() {
    let mut cfg = DiffUiBaselineConfig {
        schema_version: 2,
        ..DiffUiBaselineConfig::default()
    };
    assert!(cfg.validate().is_err());

    cfg.schema_version = 1;
    cfg.ignore_regions = vec![IgnoreRegionRect::normalized(0.8, 0.0, 0.5, 0.1, "overflow")];
    assert!(cfg.validate().is_err());

    cfg.ignore_regions = vec![IgnoreRegionRect::pixels(-1.0, 0.0, 10.0, 10.0, "negative")];
    assert!(cfg.validate().is_err());

    cfg.ignore_regions = vec![IgnoreRegionRect::pixels(0.0, 0.0, 0.0, 10.0, "zero width")];
    assert!(cfg.validate().is_err());

    cfg.ignore_regions.clear();
    cfg.default_max_changed_percent = Some(105.0);
    assert!(cfg.validate().is_err());
}

#[test]
fn per_state_override_resolution_and_budget_conversion() {
    let mut states = BTreeMap::new();
    states.insert(
        "dark_ax_xxxl".to_string(),
        StateBaselineOverride {
            pixel_threshold: Some(12),
            max_changed_percent: Some(2.5),
            ignore_regions: vec![IgnoreRegionRect::pixels(
                4.0,
                16.0,
                20.0,
                10.0,
                "live_badge_px",
            )],
        },
    );
    let cfg = DiffUiBaselineConfig {
        schema_version: 1,
        presets: vec![PRESET_IOS_STATUS_BAR.to_string()],
        ignore_regions: vec![
            IgnoreRegionRect::normalized(0.0, 0.9, 1.0, 0.1, "global_footer"),
            IgnoreRegionRect::normalized(0.1, 0.1, 0.2, 0.1, "compact_only")
                .for_state("compact_light"),
        ],
        default_pixel_threshold: Some(5),
        default_max_changed_percent: Some(0.25),
        max_binary_delta_bytes: Some(200_000),
        fail_on_new_layout_issues: Some(false),
        fail_on_feel_regression: Some(false),
        states,
    };

    let dark = cfg.resolve_for_state("Dark + AX-XXXL", None, None).unwrap();
    assert_eq!(dark.pixel_threshold, 12);
    assert_eq!(dark.max_changed_percent, Some(2.5));
    let dark_labels: Vec<String> = dark
        .ignore_regions
        .iter()
        .map(IgnoreRegionRect::display_label)
        .collect();
    assert_eq!(
        dark_labels,
        vec!["ios-status-bar", "global_footer", "live_badge_px"]
    );

    let compact = cfg.resolve_for_state("compact_light", None, None).unwrap();
    assert_eq!(compact.pixel_threshold, 5);
    assert_eq!(compact.max_changed_percent, Some(0.25));
    let compact_labels: Vec<String> = compact
        .ignore_regions
        .iter()
        .map(IgnoreRegionRect::display_label)
        .collect();
    assert_eq!(
        compact_labels,
        vec!["ios-status-bar", "global_footer", "compact_only"]
    );

    // Explicit CLI overrides take precedence.
    let cli_ov = cfg
        .resolve_for_state("dark_ax_xxxl", Some(3), Some(0.1))
        .unwrap();
    assert_eq!(cli_ov.pixel_threshold, 3);
    assert_eq!(cli_ov.max_changed_percent, Some(0.1));

    let budgets = cfg.to_diff_ui_budgets(None);
    assert_eq!(budgets.max_changed_percent, Some(0.25));
    assert_eq!(
        budgets.per_state_max_changed_percent.get("dark_ax_xxxl"),
        Some(&2.5)
    );
    assert_eq!(budgets.max_bundle_growth_bytes, Some(200_000));
    assert!(!budgets.fail_on_new_layout_issues);
    assert!(!budgets.fail_on_feel_regression);
}

#[test]
fn status_bar_clock_diff_fails_without_preset_and_passes_with_hatched_mask_overlay() {
    use crate::diff_ui::{
        assemble_diff_ui_report, compare_png_frames, compare_png_frames_with_masks,
        DiffUiAssembleInput, DiffUiBudgets, DiffUiStateInput, DiffUiVerdict,
        DIFF_UI_MASK_BORDER_RGBA, DIFF_UI_PANEL_GAP_PX, DIFF_UI_PANEL_HEADER_PX,
        DIFF_UI_PANEL_PAD_PX,
    };
    use crate::matrix_act::fill_rect_rgba;
    use xcloom_sim::png_diff::{decode_png_rgba, encode_png_rgba, RgbaImage};

    // 120x200 real PNG frame: status bar clock sits at y = 2..8 (< 5% of 200px).
    let base_img = RgbaImage {
        width: 120,
        height: 200,
        pixels: [242u8, 244, 248, 255].repeat(120 * 200),
    };
    let mut head_img = base_img.clone();
    // Simulate clock changing from "9:41" to "9:42" inside y < 5% (rows 2..8).
    fill_rect_rgba(&mut head_img, 14, 2, 26, 6, [18, 20, 24, 255]);

    let base_png = encode_png_rgba(&base_img).unwrap();
    let head_png = encode_png_rgba(&head_img).unwrap();

    // WITHOUT "ios-status-bar" preset: clock change triggers a pixel diff and fails a 0.1% budget.
    let unmasked = compare_png_frames(&base_png, &head_png, &PixelDiffOptions::default()).unwrap();
    assert_eq!(unmasked.changed_pixels, 26 * 6);
    assert_eq!(unmasked.masked_pixels, 0);
    assert!(unmasked.active_ignore_regions.is_empty());
    assert!(unmasked.changed_percent > 0.5);

    let fail_report = assemble_diff_ui_report(DiffUiAssembleInput {
        base_ref: "main".to_string(),
        head_ref: "feat/clock-noise".to_string(),
        base_commit: None,
        head_commit: None,
        states: vec![DiffUiStateInput {
            state_id: "standard_light".to_string(),
            label: "Standard Light".to_string(),
            visual: unmasked,
            layout: None,
        }],
        missing_in_head: Vec::new(),
        added_in_head: Vec::new(),
        feel_base: None,
        feel_head: None,
        size_base: None,
        size_head: None,
        budgets: DiffUiBudgets {
            max_changed_percent: Some(0.1),
            ..DiffUiBudgets::default()
        },
    })
    .unwrap();
    assert_eq!(fail_report.verdict, DiffUiVerdict::Fail);

    // WITH "ios-status-bar" preset: zero changed pixels, exact masked count, Pass verdict.
    let baseline = DiffUiBaselineConfig {
        schema_version: 1,
        presets: vec![PRESET_IOS_STATUS_BAR.to_string()],
        default_max_changed_percent: Some(0.1),
        ..DiffUiBaselineConfig::default()
    };
    let resolved = baseline
        .resolve_for_state("standard_light", None, None)
        .unwrap();
    let masked = compare_png_frames_with_masks(
        &base_png,
        &head_png,
        &resolved.to_pixel_diff_options(),
        &resolved.ignore_regions,
    )
    .unwrap();

    assert_eq!(masked.changed_pixels, 0);
    assert_eq!(masked.changed_percent, 0.0);
    assert_eq!(masked.max_channel_delta, 0);
    assert_eq!(masked.mean_rgb_delta, 0.0);
    assert!(masked.changed_bbox.is_none());
    // Top 5.5% of 200px = 11 rows * 120 cols = 1320 masked pixels.
    assert_eq!(masked.masked_pixels, 120 * 11);
    assert_eq!(masked.active_ignore_regions, vec!["ios-status-bar"]);

    // Decode the rendered 3-panel PNG and inspect the center DIFF panel for the hatched mask + border.
    let panel = decode_png_rgba(&masked.panel_png).unwrap();
    let slot_w = 120u32;
    let diff_origin_x = DIFF_UI_PANEL_PAD_PX + slot_w + DIFF_UI_PANEL_GAP_PX;
    let diff_origin_y = DIFF_UI_PANEL_PAD_PX + DIFF_UI_PANEL_HEADER_PX;

    let pixel_at = |x: u32, y: u32| -> [u8; 4] {
        let idx = ((y as usize) * (panel.width as usize) + (x as usize)) * 4;
        [
            panel.pixels[idx],
            panel.pixels[idx + 1],
            panel.pixels[idx + 2],
            panel.pixels[idx + 3],
        ]
    };

    // Bottom edge of the 11px status-bar mask rectangle on the DIFF panel must carry the slate outline.
    let mask_border_px = pixel_at(diff_origin_x + 20, diff_origin_y + 10);
    assert_eq!(
        mask_border_px, DIFF_UI_MASK_BORDER_RGBA,
        "expected slate mask outline on center DIFF panel"
    );

    // Interior of the masked strip must exhibit alternating diagonal hatch stripes.
    let mut interior_colors = BTreeSet::new();
    for x in 4..20u32 {
        interior_colors.insert(pixel_at(diff_origin_x + x, diff_origin_y + 5));
    }
    assert!(
        interior_colors.len() >= 2,
        "expected diagonal hatch stripe contrast inside masked region, got {interior_colors:?}"
    );

    // Unmasked region below the status bar must stay plain dimmed grayscale (uniform on solid bg).
    let unmasked_px_a = pixel_at(diff_origin_x + 10, diff_origin_y + 50);
    let unmasked_px_b = pixel_at(diff_origin_x + 11, diff_origin_y + 50);
    assert_eq!(unmasked_px_a, unmasked_px_b);
    assert_ne!(unmasked_px_a, mask_border_px);

    let pass_report = assemble_diff_ui_report(DiffUiAssembleInput {
        base_ref: "main".to_string(),
        head_ref: "feat/clock-noise".to_string(),
        base_commit: None,
        head_commit: None,
        states: vec![DiffUiStateInput {
            state_id: "standard_light".to_string(),
            label: "Standard Light".to_string(),
            visual: masked,
            layout: None,
        }],
        missing_in_head: Vec::new(),
        added_in_head: Vec::new(),
        feel_base: None,
        feel_head: None,
        size_base: None,
        size_head: None,
        budgets: baseline.to_diff_ui_budgets(None),
    })
    .unwrap();
    assert_eq!(pass_report.verdict, DiffUiVerdict::Pass);
}

#[test]
fn per_state_normalized_and_pixel_masks_exclude_masked_deltas_and_enforce_state_budgets() {
    use crate::diff_ui::{
        assemble_diff_ui_report, compare_png_frames_with_masks, DiffUiAssembleInput,
        DiffUiStateInput, DiffUiVerdict, FeelSnapshot,
    };
    use crate::matrix_act::fill_rect_rgba;
    use xcloom_sim::png_diff::{encode_png_rgba, RgbaImage};

    // 100x100 frame:
    // - Top-left (0..20, 0..10) has a huge delta (250) inside overlapping normalized + pixel masks.
    // - Center (40..50, 40..50) = 100 pixels has a subtle delta of 10 per channel.
    let base_img = RgbaImage {
        width: 100,
        height: 100,
        pixels: [200u8, 200, 200, 255].repeat(100 * 100),
    };
    let mut head_img = base_img.clone();
    fill_rect_rgba(&mut head_img, 0, 0, 20, 10, [0, 0, 0, 255]);
    fill_rect_rgba(&mut head_img, 40, 40, 10, 10, [190, 190, 190, 255]);

    let base_png = encode_png_rgba(&base_img).unwrap();
    let head_png = encode_png_rgba(&head_img).unwrap();

    let mut states = BTreeMap::new();
    states.insert(
        "dark_ax_xxxl".to_string(),
        StateBaselineOverride {
            // High threshold absorbs the delta-10 subtle AA shift completely.
            pixel_threshold: Some(12),
            max_changed_percent: Some(0.5),
            ignore_regions: vec![IgnoreRegionRect::pixels(
                0.0,
                0.0,
                20.0,
                10.0,
                "top_left_clock_px",
            )],
        },
    );
    states.insert(
        "compact_light".to_string(),
        StateBaselineOverride {
            // Tight threshold catches the delta-10 block (~1.05% of unmasked pixels),
            // but compact_light allows up to 2.0%.
            pixel_threshold: Some(6),
            max_changed_percent: Some(2.0),
            ignore_regions: vec![IgnoreRegionRect::pixels(
                10.0,
                0.0,
                10.0,
                10.0,
                "overlap_badge_px",
            )],
        },
    );

    let cfg = DiffUiBaselineConfig {
        schema_version: 1,
        presets: vec![PRESET_IOS_STATUS_BAR.to_string()],
        ignore_regions: vec![IgnoreRegionRect::normalized(
            0.0,
            0.0,
            0.20,
            0.10,
            "top_left_norm",
        )],
        default_pixel_threshold: Some(6),
        default_max_changed_percent: Some(0.5),
        max_binary_delta_bytes: None,
        fail_on_new_layout_issues: Some(false),
        fail_on_feel_regression: Some(false),
        states,
    };

    // Dark + AX-XXXL: masked huge delta excluded, subtle delta-10 below threshold 12 => 0 changed!
    let dark_res = cfg.resolve_for_state("dark_ax_xxxl", None, None).unwrap();
    let dark_visual = dark_res.compare_png_frames(&base_png, &head_png).unwrap();
    assert_eq!(dark_visual.changed_pixels, 0);
    // Max unmasked delta is 10 (the masked delta-200 block must NOT leak into max_channel_delta!).
    assert_eq!(dark_visual.max_channel_delta, 10);
    // Overlapping regions: status-bar is 100x6 = 600 px; top_left_norm & top_left_clock_px are 20x10 = 200 px
    // overlapping rows 0..6 (20x6 = 120 px) => unique masked = 600 + 80 = 680 px (never double-counted!).
    assert_eq!(dark_visual.masked_pixels, 680);

    // Compact Light: threshold 6 flags the 100px center block; budget 2.0% passes (~1.07% of 9320 unmasked px).
    let compact_res = cfg.resolve_for_state("compact_light", None, None).unwrap();
    let compact_visual = compare_png_frames_with_masks(
        &base_png,
        &head_png,
        &compact_res.to_pixel_diff_options(),
        &compact_res.ignore_regions,
    )
    .unwrap();
    assert_eq!(compact_visual.changed_pixels, 100);
    assert_eq!(compact_visual.masked_pixels, 680);
    assert_eq!(compact_visual.changed_bbox, Some([40, 40, 49, 49]));
    let expected_pct = (100.0 / (10_000.0 - 680.0)) * 100.0;
    assert!((compact_visual.changed_percent - expected_pct).abs() < 1e-9);
    let expected_mean = (100.0 * 30.0) / (3.0 * (10_000.0 - 680.0));
    assert!((compact_visual.mean_rgb_delta - expected_mean).abs() < 1e-9);

    // Assemble report with feel regression demoted to Warn via fail_on_feel_regression = false.
    let report = assemble_diff_ui_report(DiffUiAssembleInput {
        base_ref: "main".to_string(),
        head_ref: "feat/state-overrides".to_string(),
        base_commit: None,
        head_commit: None,
        states: vec![
            DiffUiStateInput {
                state_id: "dark_ax_xxxl".to_string(),
                label: "Dark + AX-XXXL".to_string(),
                visual: dark_visual,
                layout: None,
            },
            DiffUiStateInput {
                state_id: "compact_light".to_string(),
                label: "Compact Light".to_string(),
                visual: compact_visual,
                layout: None,
            },
        ],
        missing_in_head: Vec::new(),
        added_in_head: Vec::new(),
        feel_base: Some(FeelSnapshot {
            hitch_count: 0,
            ..FeelSnapshot::default()
        }),
        feel_head: Some(FeelSnapshot {
            hitch_count: 1,
            ..FeelSnapshot::default()
        }),
        size_base: None,
        size_head: None,
        budgets: cfg.to_diff_ui_budgets(None),
    })
    .unwrap();

    // Neither state failed visual budget, and feel regression was demoted to Warn.
    assert_eq!(report.verdict, DiffUiVerdict::Warn);
    assert!(report.fail_reasons.is_empty());
    assert!(report.warn_reasons.iter().any(|r| r.starts_with("feel:")));
}
