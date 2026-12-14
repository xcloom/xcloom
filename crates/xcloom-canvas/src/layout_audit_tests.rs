use super::*;
use crate::dag::{BranchAxis, DiffStat, NodeEnvProfile, NodeTelemetryHud};
use proptest::prelude::*;
use serde_json::json;
use std::path::PathBuf;

fn fast_proptest_config() -> ProptestConfig {
    ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

fn make_test_node() -> FrameNode {
    FrameNode {
        id: "node-audit".to_string(),
        parent_id: Some("root".to_string()),
        axis: BranchAxis::Variant,
        label: "Checkout".to_string(),
        env: NodeEnvProfile::default(),
        pos: (0.0, 0.0),
        worktree_dir: PathBuf::from("/tmp/wt"),
        container_dir: None,
        replay_actions: Vec::new(),
        frame_png_path: PathBuf::from("/tmp/frame.png"),
        tree_json_path: None,
        control_port: None,
        pid: None,
        patch_gen: 1,
        telemetry: NodeTelemetryHud {
            fps: Some(60.0),
            hitch_ms: Some(1.2),
            rss_bytes: Some(32 * 1024 * 1024),
            rss_delta_bytes: Some(0),
            ipa_delta_bytes: Some(0),
            last_patch_ms: Some(140.0),
            oslog_faults: 0,
            health: "ok".to_string(),
        },
        diff_stat: DiffStat::clean(),
        status: "ready".to_string(),
        created_at: "2026-11-18T00:00:00Z".to_string(),
        pin_comments: Vec::new(),
        agent_status: None,
        prompt: None,
        last_diagnostics: Vec::new(),
        motion_video: None,
        simulator_udid: None,
        surfaces: None,
        feel: None,
        last_build: None,
    }
}

#[test]
fn no_evidence_report_never_passes_or_scores() {
    let rep = LayoutAuditReport::no_evidence("node-x", 393.0, 852.0, "no live tree");
    assert!(!rep.passed);
    assert_eq!(rep.score, 0);
    assert!(rep.issues.is_empty());
    assert!(!rep.has_evidence());
    assert_eq!(rep.evidence, "none");
    assert!(rep.limitations[0].contains("no live tree"));
}

#[test]
fn hig_rules_respect_system_controls_hit_regions_intentional_ellipsis_and_crease_edges() {
    let node = make_test_node();
    // 1. System UISwitch draws 51x31pt but its touch region is system-provided: no violation.
    //    A custom control with an explicit 44x44 hit region also passes; a 30x30 hit region fails.
    let tree = json!({
        "viewport": { "width": 393, "height": 852 },
        "elements": [
            { "id": "@sw", "role": "UISwitch", "label": "Wi-Fi", "frame": { "x": 300, "y": 100, "w": 51, "h": 31 } },
            { "id": "@b1", "role": "UIButton", "label": "Info", "frame": { "x": 20, "y": 100, "w": 22, "h": 22 },
              "hit_frame": { "x": 9, "y": 89, "w": 44, "h": 44 } },
            { "id": "@b2", "role": "UIButton", "label": "Close", "frame": { "x": 20, "y": 200, "w": 30, "h": 30 },
              "hit_frame": { "x": 20, "y": 200, "w": 30, "h": 30 } },
            { "id": "@l1", "role": "UILabel", "label": "Loading…", "frame": { "x": 20, "y": 300, "w": 200, "h": 24 } }
        ]
    });
    let rep = audit_node_layout(&node, &tree);
    let small: Vec<&str> = rep
        .issues
        .iter()
        .filter(|i| i.code == HIG_TAP_TARGET_TOO_SMALL)
        .filter_map(|i| i.element_id.as_deref())
        .collect();
    assert_eq!(small, vec!["@b2"], "issues={:#?}", rep.issues);
    let trunc = rep
        .issues
        .iter()
        .find(|i| i.code == TEXT_TRUNCATION)
        .unwrap();
    assert_eq!(trunc.severity, "info", "ellipsis alone is only a hint");
    assert_eq!(rep.source, "uikit_view_hierarchy");

    // 2. Only the explicit runtime flag makes truncation a scored warning.
    let flagged = audit_node_layout(
        &node,
        &json!({ "elements": [
            { "id": "@t", "role": "UILabel", "label": "Loading…", "truncated": false, "frame": { "x": 20, "y": 80, "w": 200, "h": 24 } }
        ]}),
    );
    assert!(flagged.passed, "{flagged:#?}");

    // 3. A control that starts inside the crease band and extends outwards is reported.
    let mut duo = make_test_node();
    duo.env = duo.env.iphone_duo_unfolded_preset();
    let crease_tree = json!({
        "viewport": { "width": 951, "height": 669 },
        "elements": [
            { "id": "@edge", "role": "Button", "label": "Next", "frame": { "x": 470, "y": 300, "w": 120, "h": 50 } },
            { "id": "@left", "role": "Button", "label": "Back", "frame": { "x": 300, "y": 300, "w": 150, "h": 50 } }
        ]
    });
    let crease = audit_node_layout(&duo, &crease_tree);
    let hit: Vec<&str> = crease
        .issues
        .iter()
        .filter(|i| i.code == DUO_HINGE_CREASE_OCCLUSION)
        .filter_map(|i| i.element_id.as_deref())
        .collect();
    assert_eq!(hit, vec!["@edge"], "{:#?}", crease.issues);
    assert!(crease.issues[0].message.contains("configured assumption"));
}

#[test]
fn sibling_overlap_ignores_nested_views_of_one_control_and_flags_real_sibling_controls() {
    let node = make_test_node();
    // NSButton and its inner cell/label view report the same frame: one control, no overlap.
    let nested = json!({
        "viewport": { "width": 393, "height": 852 },
        "elements": [
            { "id": "@btn", "role": "NSButton", "label": "Pay", "frame": { "x": 20, "y": 100, "w": 120, "h": 44 } },
            { "id": "@btn_label", "role": "NSButtonCell", "label": "Pay", "frame": { "x": 20, "y": 100, "w": 120, "h": 44 } },
            { "id": "@btn_text", "role": "NSButton", "label": "Pay", "frame": { "x": 20.5, "y": 100, "w": 119.5, "h": 44 } },
            { "id": "@txt_a", "role": "Text", "label": "Total", "frame": { "x": 20, "y": 200, "w": 120, "h": 20 } },
            { "id": "@txt_b", "role": "Text", "label": "Tax", "frame": { "x": 60, "y": 205, "w": 120, "h": 20 } },
            { "id": "@small", "role": "NSButton", "label": "?", "frame": { "x": 300, "y": 400, "w": 22, "h": 22 } }
        ]
    });
    let rep = audit_node_layout(&node, &nested);
    assert!(
        !rep.issues.iter().any(|i| i.code == SIBLING_OVERLAP),
        "{:#?}",
        rep.issues
    );
    assert_eq!(rep.source, "macos_nsview_hierarchy");
    assert!(rep.limitations.iter().any(|l| l.contains("NSHostingView")));
    // On a macOS NSView tree, touch-target findings are informational only.
    let small: Vec<&LayoutAuditIssue> = rep
        .issues
        .iter()
        .filter(|i| i.code == HIG_TAP_TARGET_TOO_SMALL)
        .collect();
    assert_eq!(small.len(), 1);
    assert_eq!(small[0].severity, "info");
    assert!(rep.passed, "info findings are not scored: {rep:#?}");

    let siblings = json!({
        "viewport": { "width": 393, "height": 852 },
        "elements": [
            { "id": "@a", "role": "UIButton", "label": "Buy", "frame": { "x": 20, "y": 100, "w": 120, "h": 50 } },
            { "id": "@b", "role": "UIButton", "label": "Share", "frame": { "x": 100, "y": 120, "w": 120, "h": 50 } }
        ]
    });
    let rep2 = audit_node_layout(&node, &siblings);
    assert!(rep2.issues.iter().any(|i| i.code == SIBLING_OVERLAP));
}

#[test]
fn detects_all_five_hig_and_geometry_violation_classes() {
    let mut node = make_test_node();
    node.telemetry.hitch_ms = Some(23.4);
    node.telemetry.oslog_faults = 2;

    let tree = json!({
        "viewport": { "width": 393, "height": 852 },
        "elements": [
            // Parent root view enclosing `@e2`, `@e3`, `@e4` (must NOT trigger sibling overlap with children)
            { "id": "@e1", "role": "NSView", "label": "", "frame": { "x": 0, "y": 0, "w": 393, "h": 852 } },
            // 1. Small tap target (`28x28pt < 44x44pt`)
            { "id": "@e2", "role": "UIButton", "label": "Close", "frame": { "x": 20, "y": 60, "w": 28, "h": 28 } },
            // 2. Truncated ellipsis title (heuristic hint) on a control colliding with sibling `@e4`
            { "id": "@e3", "role": "UIButton", "label": "Shipping Address Summary…", "frame": { "x": 20, "y": 140, "w": 220, "h": 30 } },
            // 3. Overlapping sibling control (`y: 150` overlaps `@e3` `140..170`)
            { "id": "@e4", "role": "UIButton", "label": "Price $49", "frame": { "x": 120, "y": 150, "w": 140, "h": 30 } },
            // 4. Viewport horizontal overflow (`x + w = 430 > 393`)
            { "id": "@e5", "role": "Card", "label": "Wide Banner", "frame": { "x": 30, "y": 240, "w": 400, "h": 80 } }
        ]
    });

    let report = audit_node_layout(&node, &tree);
    assert!(!report.passed);
    let codes: Vec<&str> = report.issues.iter().map(|i| i.code.as_str()).collect();
    assert!(codes.contains(&HIG_TAP_TARGET_TOO_SMALL), "codes={codes:?}");
    assert!(codes.contains(&TEXT_TRUNCATION), "codes={codes:?}");
    assert!(codes.contains(&SIBLING_OVERLAP), "codes={codes:?}");
    assert!(codes.contains(&VIEWPORT_OVERFLOW), "codes={codes:?}");
    assert!(codes.contains(&FRAME_HITCH), "codes={codes:?}");

    let critique = report.to_critique_prompt_block();
    assert!(critique.contains("HIG_TAP_TARGET_TOO_SMALL"));
    assert!(critique.contains("SIBLING_OVERLAP"));
    assert!(critique.contains("FRAME_HITCH"));
}

#[test]
fn parent_container_enclosing_buttons_does_not_false_positive_sibling_overlap() {
    let node = make_test_node();
    let tree = json!({
        "viewport": { "width": 393, "height": 852 },
        "elements": [
            { "id": "@e1", "role": "Card", "label": "Container", "frame": { "x": 16, "y": 100, "w": 361, "h": 200 } },
            { "id": "@e2", "role": "Button", "label": "Primary", "frame": { "x": 32, "y": 120, "w": 329, "h": 50 } },
            { "id": "@e3", "role": "Button", "label": "Secondary", "frame": { "x": 32, "y": 190, "w": 329, "h": 50 } }
        ]
    });
    let rep = audit_node_layout(&node, &tree);
    assert!(rep.passed, "unexpected issues: {:#?}", rep.issues);
}

#[test]
fn detects_three_dot_ascii_ellipsis_and_explicit_truncated_flag() {
    let node = make_test_node();
    let tree = json!({
        "viewport": { "width": 393, "height": 852 },
        "elements": [
            { "id": "@e1", "role": "Text", "label": "Billing address...", "frame": { "x": 20, "y": 80, "w": 200, "h": 24 } },
            { "id": "@e2", "role": "Text", "label": "Full text", "truncated": true, "frame": { "x": 20, "y": 120, "w": 200, "h": 24 } }
        ]
    });
    let rep = audit_node_layout(&node, &tree);
    let trunc: Vec<(&str, &str)> = rep
        .issues
        .iter()
        .filter(|i| i.code == TEXT_TRUNCATION)
        .map(|i| (i.element_id.as_deref().unwrap_or(""), i.severity.as_str()))
        .collect();
    assert_eq!(trunc, vec![("@e1", "info"), ("@e2", "warning")]);
}

#[test]
fn detects_pseudo_2x_and_xxxl_dynamic_type_horizontal_squeeze() {
    let mut node = make_test_node();
    node.env.pseudo_locale_2x = true;
    let tree = json!({
        "viewport": { "width": 375, "height": 667 },
        "elements": [
            { "id": "@e1", "role": "UILabel", "label": "[~~ CONFIRM ORDER NOW ~~]", "frame": { "x": 20, "y": 80, "w": 110, "h": 22 } }
        ]
    });
    let rep = audit_node_layout(&node, &tree);
    assert!(rep.issues.iter().any(|i| i.code == TEXT_TRUNCATION));
}

#[test]
fn detects_negative_coordinate_and_vertical_bottom_viewport_overflow() {
    let node = make_test_node();
    let tree = json!({
        "viewport": { "width": 393, "height": 852 },
        "elements": [
            { "id": "@e1", "role": "View", "label": "LeftBleed", "frame": { "x": -12, "y": 100, "w": 100, "h": 50 } },
            { "id": "@e2", "role": "View", "label": "BottomBleed", "frame": { "x": 20, "y": 820, "w": 100, "h": 60 } }
        ]
    });
    let rep = audit_node_layout(&node, &tree);
    let overflow_count = rep
        .issues
        .iter()
        .filter(|i| i.code == VIEWPORT_OVERFLOW)
        .count();
    assert_eq!(overflow_count, 2);
}

#[test]
fn detects_nested_children_tree_sibling_overlap_accurately() {
    let node = make_test_node();
    let tree = json!({
        "id": "@root",
        "role": "VStack",
        "frame": { "x": 0, "y": 0, "w": 393, "h": 852 },
        "children": [
            { "id": "@c1", "role": "Button", "frame": { "x": 20, "y": 100, "w": 200, "h": 80 } },
            { "id": "@c2", "role": "Button", "frame": { "x": 20, "y": 150, "w": 200, "h": 80 } }
        ]
    });
    let rep = audit_node_layout(&node, &tree);
    assert!(rep.issues.iter().any(|i| i.code == SIBLING_OVERLAP));
}

#[test]
fn ignores_background_and_scrim_roles_for_sibling_overlap() {
    let node = make_test_node();
    let tree = json!({
        "viewport": { "width": 393, "height": 852 },
        "elements": [
            { "id": "@bg", "role": "BackgroundView", "label": "", "frame": { "x": 20, "y": 100, "w": 300, "h": 120 } },
            { "id": "@fg", "role": "Card", "label": "Hero", "frame": { "x": 20, "y": 100, "w": 300, "h": 120 } }
        ]
    });
    let rep = audit_node_layout(&node, &tree);
    assert!(!rep.issues.iter().any(|i| i.code == SIBLING_OVERLAP));
}

#[test]
fn detects_oslog_faults_even_when_hitch_ms_is_low() {
    let mut node = make_test_node();
    node.telemetry.hitch_ms = Some(2.0);
    node.telemetry.oslog_faults = 3;
    let tree = json!({ "viewport": { "width": 393, "height": 852 }, "elements": [] });
    let rep = audit_node_layout(&node, &tree);
    assert!(rep.issues.iter().any(|i| i.code == FRAME_HITCH));
}

#[test]
fn interactive_controls_at_exact_44x44pt_pass_hig_minimum() {
    let node = make_test_node();
    let tree = json!({
        "viewport": { "width": 393, "height": 852 },
        "elements": [
            { "id": "@b1", "role": "Button", "label": "OK", "frame": { "x": 20, "y": 100, "w": 44, "h": 44 } },
            { "id": "@t1", "role": "Toggle", "label": "Wi-Fi", "frame": { "x": 80, "y": 100, "w": 51, "h": 44 } }
        ]
    });
    let rep = audit_node_layout(&node, &tree);
    assert!(rep.passed);
}

#[test]
fn score_clamps_cleanly_at_zero_under_many_violations() {
    let mut node = make_test_node();
    node.telemetry.hitch_ms = Some(40.0);
    let elems: Vec<Value> = (0..12)
        .map(|i| {
            json!({
                "id": format!("@b{i}"),
                "role": "Button",
                "label": "Tiny…",
                "frame": { "x": 450, "y": i * 30, "w": 20, "h": 20 }
            })
        })
        .collect();
    let rep = audit_node_layout(&node, &json!({ "elements": elems }));
    assert_eq!(rep.score, 0);
    assert!(!rep.passed);
}

#[test]
fn audits_iphone_duo_hinge_crease_occlusion_tent_pose_and_letterbox_fixed_width() {
    // 1. Clean two-column `NavigationSplitView` on unfolded 951x669 iPhone Duo passes with 100!
    let mut duo_ok = make_test_node();
    duo_ok.env = duo_ok.env.iphone_duo_unfolded_preset();
    let split_tree = json!({
        "viewport": { "width": 951, "height": 669 },
        "elements": [
            { "id": "@root", "role": "View", "frame": { "x": 0, "y": 0, "w": 951, "h": 669 } },
            { "id": "@sidebar", "role": "Card", "label": "Wallet Sidebar", "frame": { "x": 24, "y": 60, "w": 427, "h": 560 } },
            { "id": "@detail", "role": "Card", "label": "Balance Detail", "frame": { "x": 500, "y": 60, "w": 427, "h": 560 } },
            { "id": "@pay", "role": "Button", "label": "Send Money", "frame": { "x": 520, "y": 540, "w": 220, "h": 50 } }
        ]
    });
    let ok_rep = audit_node_layout(&duo_ok, &split_tree);
    assert!(
        ok_rep.passed,
        "expected 2-column Duo split view to pass: {ok_rep:#?}"
    );
    assert_eq!(ok_rep.score, 100);

    // 2. Centered compact 393pt column with interactive button straddling x=463.5..487.5 triggers BOTH warnings!
    let letterboxed_crease_tree = json!({
        "viewport": { "width": 951, "height": 669 },
        "elements": [
            { "id": "@wrapper", "role": "UIWindow", "frame": { "x": 0, "y": 0, "w": 951, "h": 669 } },
            { "id": "@col", "role": "Card", "label": "Hardcoded 393pt", "frame": { "x": 279, "y": 60, "w": 393, "h": 540 } },
            { "id": "@cta", "role": "Button", "label": "Confirm Pay", "frame": { "x": 375.5, "y": 500, "w": 200, "h": 50 } }
        ]
    });
    let bad_rep = audit_node_layout(&duo_ok, &letterboxed_crease_tree);
    let codes: Vec<&str> = bad_rep.issues.iter().map(|i| i.code.as_str()).collect();
    assert!(
        codes.contains(&DUO_HINGE_CREASE_OCCLUSION),
        "codes={codes:?}"
    );
    assert!(
        codes.contains(&DUO_LETTERBOX_FIXED_WIDTH),
        "codes={codes:?}"
    );
    let hinge_issue = bad_rep
        .issues
        .iter()
        .find(|i| i.code == DUO_HINGE_CREASE_OCCLUSION)
        .unwrap();
    assert_eq!(hinge_issue.severity, "warning");
    assert!(hinge_issue
        .suggestion
        .contains("GeometryProxy.reservedRegions(kind: .division)"));
    assert!(hinge_issue.suggestion.contains("openHacking/DuoKit"));
    let letter_issue = bad_rep
        .issues
        .iter()
        .find(|i| i.code == DUO_LETTERBOX_FIXED_WIDTH)
        .unwrap();
    assert_eq!(letter_issue.severity, "warning");
    assert!(letter_issue.suggestion.contains("NavigationSplitView"));
    assert!(letter_issue.suggestion.contains("sidebarAdaptable"));

    // 3. Tent pose (669x951) checks horizontal central crease y=463.5..487.5pt!
    let mut duo_tent = make_test_node();
    duo_tent.env = duo_tent.env.iphone_duo_tent_preset();
    assert_eq!((duo_tent.env.width_pt, duo_tent.env.height_pt), (669, 951));
    let tent_tree = json!({
        "viewport": { "width": 669, "height": 951 },
        "elements": [
            { "id": "@top", "role": "Card", "label": "Video Player", "frame": { "x": 24, "y": 24, "w": 621, "h": 420 } },
            { "id": "@hinge_btn", "role": "Button", "label": "Play/Pause", "frame": { "x": 260, "y": 450, "w": 150, "h": 52 } }
        ]
    });
    let tent_rep = audit_node_layout(&duo_tent, &tent_tree);
    let tent_issue = tent_rep
        .issues
        .iter()
        .find(|i| i.code == DUO_HINGE_CREASE_OCCLUSION)
        .expect("expected horizontal tent crease warning at y=463.5..487.5");
    assert!(
        tent_issue.message.contains("y=463.5..487.5pt"),
        "msg={}",
        tent_issue.message
    );

    // 3b. Unfolded portrait (669x951) ALSO checks horizontal crease y=463.5..487.5pt (not vertical x=334.5)!
    let mut duo_portrait = make_test_node();
    duo_portrait.env = duo_portrait.env.iphone_duo_unfolded_portrait_preset();
    let portrait_clean_tree = json!({
        "viewport": { "width": 669, "height": 951 },
        "elements": [
            { "id": "@top_left", "role": "Card", "label": "Summary Left", "frame": { "x": 24, "y": 40, "w": 298, "h": 280 } },
            { "id": "@top_right", "role": "Card", "label": "Summary Right", "frame": { "x": 347, "y": 40, "w": 298, "h": 280 } },
            { "id": "@centered_top_btn", "role": "Button", "label": "Action Above Hinge", "frame": { "x": 260, "y": 360, "w": 150, "h": 50 } },
            { "id": "@bottom_pane", "role": "Card", "label": "Bottom Pane", "frame": { "x": 24, "y": 500, "w": 580, "h": 400 } }
        ]
    });
    let portrait_ok = audit_node_layout(&duo_portrait, &portrait_clean_tree);
    assert!(
        portrait_ok.passed,
        "centered button above y=463.5 must pass in portrait: {portrait_ok:#?}"
    );

    let portrait_bad_tree = json!({
        "viewport": { "width": 669, "height": 951 },
        "elements": [
            { "id": "@root", "role": "View", "frame": { "x": 0, "y": 0, "w": 669, "h": 951 } },
            { "id": "@straddle_y", "role": "Button", "label": "Across Fold", "frame": { "x": 40, "y": 455, "w": 200, "h": 48 } }
        ]
    });
    let portrait_bad = audit_node_layout(&duo_portrait, &portrait_bad_tree);
    let portrait_issue = portrait_bad
        .issues
        .iter()
        .find(|i| i.code == DUO_HINGE_CREASE_OCCLUSION)
        .expect("expected horizontal portrait crease warning at y=463.5..487.5");
    assert!(
        portrait_issue.message.contains("y=463.5..487.5pt"),
        "msg={}",
        portrait_issue.message
    );

    // 4. Folded 466x678 Cover posture has no inner crease and is compact width -> zero Duo warnings!
    let mut duo_cover = make_test_node();
    duo_cover.env = duo_cover.env.iphone_duo_folded_preset();
    let cover_tree = json!({
        "viewport": { "width": 466, "height": 678 },
        "elements": [
            { "id": "@cta", "role": "Button", "label": "Pay", "frame": { "x": 133, "y": 560, "w": 200, "h": 50 } }
        ]
    });
    let cover_rep = audit_node_layout(&duo_cover, &cover_tree);
    assert!(cover_rep.passed, "cover_rep={cover_rep:#?}");
}

proptest! {
    #![proptest_config(fast_proptest_config())]

    #[test]
    fn prop_hig_tap_target_and_viewport_bounds_invariants(
        btn_w in 10u16..120u16,
        btn_h in 10u16..120u16,
        btn_x in 0u16..420u16,
        hitch_tenths in 0u16..400u16,
    ) {
        let mut node = make_test_node();
        let hitch_ms = f64::from(hitch_tenths) / 10.0;
        node.telemetry.hitch_ms = Some(hitch_ms);

        let tree = json!({
            "viewport": { "width": 393, "height": 852 },
            "elements": [
                {
                    "id": "@e1",
                    "role": "Button",
                    "label": "Tap",
                    "frame": { "x": btn_x, "y": 100, "w": btn_w, "h": btn_h }
                }
            ]
        });

        let rep = audit_node_layout(&node, &tree);
        let has_small_tap = rep.issues.iter().any(|i| i.code == HIG_TAP_TARGET_TOO_SMALL);
        let has_overflow = rep.issues.iter().any(|i| i.code == VIEWPORT_OVERFLOW);
        let has_hitch = rep.issues.iter().any(|i| i.code == FRAME_HITCH);

        prop_assert_eq!(has_small_tap, btn_w < 44 || btn_h < 44);
        prop_assert_eq!(has_overflow, (btn_x + btn_w) > 393);
        prop_assert_eq!(has_hitch, hitch_ms >= 16.7);
    }
}

#[test]
fn cgrect_infinite_and_private_uikit_chrome_never_emit_spurious_viewport_overflow() {
    let node = make_test_node();
    let tree = json!({
        "viewport": { "width": 393, "height": 852 },
        "elements": [
            {
                "id": "@e45",
                "role": "_UISplitViewControllerAdaptiveColumnSeparatorView",
                "label": "",
                "frame": { "x": -8.988465674311579e307, "y": -8.988465674311579e307, "w": 1.7976931348623157e308, "h": 1.7976931348623157e308 }
            },
            {
                "id": "@e23",
                "role": "_UIBarBackground",
                "label": "",
                "frame": { "x": 0, "y": -44, "w": 393, "h": 168 }
            },
            {
                "id": "@e10",
                "role": "UILabel",
                "label": "Real Overflow",
                "frame": { "x": 350, "y": 100, "w": 120, "h": 30 }
            }
        ]
    });
    let rep = audit_node_layout(&node, &tree);
    let overflows: Vec<_> = rep
        .issues
        .iter()
        .filter(|i| i.code == VIEWPORT_OVERFLOW)
        .collect();
    assert_eq!(overflows.len(), 1, "issues={:?}", rep.issues);
    assert_eq!(overflows[0].element_id.as_deref(), Some("@e10"));
}
