use super::*;

fn sample_tree() -> UiTreeSnapshot {
    UiTreeSnapshot {
        udid: "SIM-1".into(),
        viewport_width: 393.0,
        viewport_height: 852.0,
        element_count: 3,
        elements: vec![
            UiElementNode {
                ref_id: "e1".into(),
                role: "StaticText".into(),
                identifier: "order.title".into(),
                label: "Order #42 Ready".into(),
                value: String::new(),
                enabled: true,
                focused: false,
                selected: false,
                x: 16.0,
                y: 64.0,
                width: 240.0,
                height: 24.0,
                depth: 1,
            },
            UiElementNode {
                ref_id: "e2".into(),
                role: "Button".into(),
                identifier: "order.submit".into(),
                label: "Checkout".into(),
                value: String::new(),
                enabled: true,
                focused: false,
                selected: false,
                x: 16.0,
                y: 740.0,
                width: 361.0,
                height: 50.0,
                depth: 1,
            },
            UiElementNode {
                ref_id: "e3".into(),
                role: "StaticText".into(),
                identifier: "order.subtitle".into(),
                label: "Pickup at 5:30 PM".into(),
                value: String::new(),
                enabled: true,
                focused: false,
                selected: false,
                x: 16.0,
                y: 96.0,
                width: 220.0,
                height: 20.0,
                depth: 1,
            },
        ],
    }
}

#[test]
fn evaluate_sim_assertions_passes_all_green_checks() {
    let tree = sample_tree();
    let spec = SimAssertSpec {
        exists: vec!["id:order.submit".into()],
        not_exists: vec!["id:error.banner".into()],
        text_contains: vec!["Order #42".into()],
        no_truncation: false,
        no_crashes: true,
        no_error_logs: true,
        include_private_views: false,
        first: false,
    };
    let rep = evaluate_sim_assertions("SIM-1", &spec, Some(&tree), &[], &[]);
    assert!(
        rep.ok,
        "expected pass, got: {}",
        render_sim_assert_human(&rep)
    );
    assert_eq!(rep.passed_count, 5);
    assert_eq!(rep.failed_count, 0);
    assert_eq!(rep.not_checked_count, 0);
}

#[test]
fn no_truncation_does_not_pass_text_it_cannot_see() {
    // AX-XXXL: SwiftUI draws "M. Rivera · …" in a 235x53 frame, while the accessibility label
    // still holds the full string, as on the reviewed screen.
    let mut tree = sample_tree();
    tree.elements[0].label = "M. Rivera · Field Notes · 6 pages".into();
    tree.elements[0].width = 235.0;
    tree.elements[0].height = 53.0;
    let spec = SimAssertSpec {
        exists: vec!["id:order.submit".into()],
        no_truncation: true,
        ..Default::default()
    };
    let rep = evaluate_sim_assertions("SIM-1", &spec, Some(&tree), &[], &[]);
    assert!(!rep.ok);
    assert_eq!(
        (rep.passed_count, rep.failed_count, rep.not_checked_count),
        (1, 0, 1)
    );
    assert!(
        rep.summary.starts_with("NOT CHECKED: 1/2"),
        "{}",
        rep.summary
    );
    let trunc = &rep.checks[1];
    assert!(!trunc.passed && trunc.not_checked);
    assert!(
        trunc
            .detail
            .starts_with("not checked: 2 on-screen text element(s)"),
        "{}",
        trunc.detail
    );
    assert!(render_sim_assert_human(&rep).contains("[NOT CHECKED] no_truncation"));
    let doc = serde_json::to_value(&rep).unwrap();
    assert_eq!(doc["checks"][1]["not_checked"], true);
    assert!(doc["checks"][0].get("not_checked").is_none());

    // Without text on screen there is nothing it cannot see.
    tree.elements.retain(|e| e.role == "Button");
    let rep = evaluate_sim_assertions("SIM-1", &spec, Some(&tree), &[], &[]);
    assert!(rep.ok, "{}", render_sim_assert_human(&rep));
    // Without a tree it cannot look at all.
    let rep = evaluate_sim_assertions(
        "SIM-1",
        &SimAssertSpec {
            no_truncation: true,
            ..Default::default()
        },
        None,
        &[],
        &[],
    );
    assert_eq!(rep.not_checked_count, 1);
    assert!(!rep.ok);
}

fn ocr_line(text: &str, x: f64, y: f64, w: f64, h: f64) -> crate::text_ocr::OcrLine {
    crate::text_ocr::OcrLine {
        text: text.into(),
        confidence: 1.0,
        x,
        y,
        w,
        h,
    }
}

fn with_ocr(
    tree: &UiTreeSnapshot,
    spec: &SimAssertSpec,
    lines: Vec<crate::text_ocr::OcrLine>,
) -> SimAssertReport {
    let ocr = ScreenOcr::Read(crate::text_ocr::OcrPage { lines });
    evaluate_sim_assertions_with(
        "SIM-1",
        spec,
        &SimAssertEvidence {
            tree: Some(tree),
            ocr: Some(&ocr),
            ..Default::default()
        },
    )
}

#[test]
fn no_truncation_reads_drawn_text_with_ocr() {
    let tree = sample_tree();
    let spec = SimAssertSpec {
        no_truncation: true,
        ..Default::default()
    };
    // Every text read in full: a pass that says how much it read.
    let rep = with_ocr(
        &tree,
        &spec,
        vec![
            ocr_line("Order #42 Ready", 18.0, 66.0, 150.0, 20.0),
            ocr_line("Pickup at 5:30 PM", 18.0, 97.0, 150.0, 18.0),
            ocr_line("Checkout", 160.0, 755.0, 80.0, 20.0),
        ],
    );
    assert!(rep.ok, "{}", render_sim_assert_human(&rep));
    assert!(
        rep.checks[0].detail.starts_with("3 text element(s) read"),
        "{}",
        rep.checks[0].detail
    );

    // A SwiftUI text drawn as "Pickup at 5:3…" while its label holds the full string.
    let rep = with_ocr(
        &tree,
        &spec,
        vec![
            ocr_line("Order #42 Ready", 18.0, 66.0, 150.0, 20.0),
            ocr_line("Pickup at 5:3…", 18.0, 97.0, 150.0, 18.0),
        ],
    );
    assert_eq!((rep.failed_count, rep.not_checked_count), (1, 0));
    assert!(
        rep.checks[0].detail.contains("[e3]") && rep.checks[0].detail.contains("Pickup at 5:3…"),
        "{}",
        rep.checks[0].detail
    );

    // A text OCR could not read is named, and the check could not look at it.
    let rep = with_ocr(
        &tree,
        &spec,
        vec![ocr_line("Order #42 Ready", 18.0, 66.0, 150.0, 20.0)],
    );
    assert_eq!((rep.failed_count, rep.not_checked_count), (0, 1));
    assert!(
        rep.checks[0].detail.contains("could not match 1 of 2"),
        "{}",
        rep.checks[0].detail
    );
    assert!(rep.checks[0]
        .detail
        .contains("no text read inside its frame"));

    // OCR unavailable: not checked, with the reason.
    let ocr = ScreenOcr::Unavailable("swiftc missing".into());
    let rep = evaluate_sim_assertions_with(
        "SIM-1",
        &spec,
        &SimAssertEvidence {
            tree: Some(&tree),
            ocr: Some(&ocr),
            ..Default::default()
        },
    );
    assert_eq!(rep.not_checked_count, 1);
    assert!(rep.checks[0]
        .detail
        .contains("OCR unavailable: swiftc missing"));
}

#[test]
fn text_contains_fails_when_ocr_reads_other_text_over_it() {
    let tree = sample_tree();
    let spec = SimAssertSpec {
        text_contains: vec!["Pickup".into(), "Ready".into()],
        ..Default::default()
    };
    // A floating bar in the same layer draws "Home Search" over the subtitle.
    let rep = with_ocr(
        &tree,
        &spec,
        vec![
            ocr_line("Order #42 Ready", 18.0, 66.0, 150.0, 20.0),
            ocr_line("Home   Search", 10.0, 94.0, 300.0, 24.0),
        ],
    );
    assert!(!rep.checks[0].passed);
    assert!(
        rep.checks[0].detail.contains("OCR reads \"Home   Search\""),
        "{}",
        rep.checks[0].detail
    );
    assert!(rep.checks[1].passed && rep.checks[1].detail.contains("OCR read it"));
    // Without OCR the tree match still passes, and says what it could not confirm.
    let ocr = ScreenOcr::Unavailable("not macOS".into());
    let rep = evaluate_sim_assertions_with(
        "SIM-1",
        &spec,
        &SimAssertEvidence {
            tree: Some(&tree),
            ocr: Some(&ocr),
            ..Default::default()
        },
    );
    assert!(rep.ok);
    assert!(
        rep.checks[0].detail.contains("same layer"),
        "{}",
        rep.checks[0].detail
    );
}

#[test]
fn evaluate_sim_assertions_catches_truncation_overflow_missing_element_and_error_logs() {
    let mut tree = sample_tree();
    tree.elements[0].label = "Very long truncated headline…".into();
    tree.elements[2].x = 200.0;
    tree.elements[2].width = 250.0; // right=450 > 393+4
    let spec = SimAssertSpec {
        exists: vec!["id:missing.button".into()],
        not_exists: vec!["id:order.submit".into()],
        text_contains: vec!["Nonexistent".into()],
        no_truncation: true,
        no_crashes: true,
        no_error_logs: true,
        include_private_views: false,
        first: false,
    };
    let logs = vec!["2026-11-23 [ERR] FoodTruck: Uncaught NSInternalInconsistencyException".into()];
    let rep = evaluate_sim_assertions("SIM-1", &spec, Some(&tree), &[], &logs);
    assert!(!rep.ok);
    assert_eq!(rep.failed_count, 5);
    assert_eq!(rep.passed_count, 1); // no_crashes passed
    let trunc = rep
        .checks
        .iter()
        .find(|c| c.kind == "no_truncation")
        .unwrap();
    assert!(!trunc.passed);
    assert!(trunc.detail.contains("ellipsis"));
    assert!(trunc.detail.contains("horizontal overflow"));
}

#[test]
fn text_contains_requires_the_text_on_screen() {
    let mut tree = sample_tree();
    // Scrolled below the fold: the accessibility frame starts past the 852pt viewport.
    tree.elements[2].y = 1134.0;
    let spec = SimAssertSpec {
        text_contains: vec!["Pickup".into(), "Order #42".into()],
        ..Default::default()
    };
    let rep = evaluate_sim_assertions("SIM-1", &spec, Some(&tree), &[], &[]);
    assert!(!rep.checks[0].passed);
    assert!(
        rep.checks[0].detail.contains("outside the screen"),
        "{}",
        rep.checks[0].detail
    );
    assert!(rep.checks[1].passed);
    // Partly on screen still counts.
    tree.elements[2].y = 840.0;
    let rep = evaluate_sim_assertions("SIM-1", &spec, Some(&tree), &[], &[]);
    assert!(rep.ok, "{}", render_sim_assert_human(&rep));
}

fn covering(ref_id: &str) -> OcclusionScan {
    OcclusionScan {
        unchecked: Vec::new(),
        status: "checked".into(),
        hit_tests: 1,
        covered: vec![crate::occlusion::UiOcclusion {
            ref_id: ref_id.into(),
            covered_by: "Group (0,62 393x790)".into(),
        }],
        reason: None,
    }
}

#[test]
fn exists_and_text_contains_fail_for_covered_elements() {
    let tree = sample_tree();
    let spec = SimAssertSpec {
        exists: vec!["id:order.submit".into(), "id:order.title".into()],
        text_contains: vec!["Checkout".into(), "Order #42".into()],
        ..Default::default()
    };
    let scan = covering("e2");
    let rep = evaluate_sim_assertions_with(
        "SIM-1",
        &spec,
        &SimAssertEvidence {
            tree: Some(&tree),
            occlusion: Some(&scan),
            ..Default::default()
        },
    );
    let by_target = |t: &str, kind: &str| {
        rep.checks
            .iter()
            .find(|c| c.target == t && c.kind == kind)
            .unwrap()
            .clone()
    };
    let covered = by_target("id:order.submit", "exists");
    assert!(!covered.passed);
    assert!(
        covered
            .detail
            .contains("is covered by Group (0,62 393x790)"),
        "{}",
        covered.detail
    );
    assert!(by_target("id:order.title", "exists").passed);
    let text = by_target("Checkout", "text_contains");
    assert!(!text.passed);
    assert!(
        text.detail
            .contains("contains \"Checkout\" but is covered by"),
        "{}",
        text.detail
    );
    assert!(by_target("Order #42", "text_contains").passed);
    assert_eq!(rep.occlusion.as_ref().unwrap().covered.len(), 1);
    // Without occlusion data the same tree passes.
    let rep = evaluate_sim_assertions("SIM-1", &spec, Some(&tree), &[], &[]);
    assert!(rep.ok, "{}", render_sim_assert_human(&rep));
}

#[test]
fn exists_fails_for_an_element_below_the_fold() {
    let mut tree = sample_tree();
    tree.elements[1].y = 1200.0;
    let spec = SimAssertSpec {
        exists: vec!["id:order.submit".into()],
        ..Default::default()
    };
    let rep = evaluate_sim_assertions("SIM-1", &spec, Some(&tree), &[], &[]);
    assert!(!rep.ok);
    assert!(
        rep.checks[0].detail.contains("outside the screen"),
        "{}",
        rep.checks[0].detail
    );
}
