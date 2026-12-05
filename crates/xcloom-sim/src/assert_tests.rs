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
        strict_coverage: false,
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
        rep.checks[0].detail.starts_with("2 text element(s) read"),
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

    // A text OCR could not read is named as unchecked; the texts it did read pass.
    let rep = with_ocr(
        &tree,
        &spec,
        vec![ocr_line("Order #42 Ready", 18.0, 66.0, 150.0, 20.0)],
    );
    assert_eq!((rep.failed_count, rep.not_checked_count), (0, 0));
    assert!(
        rep.checks[0].detail.contains("could not match 1 of 2"),
        "{}",
        rep.checks[0].detail
    );
    let cov = rep.checks[0].coverage.as_ref().unwrap();
    assert!(
        cov.unchecked_elements[0].contains("no text read inside its frame"),
        "{cov:?}"
    );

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
        strict_coverage: false,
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

fn node(ref_id: &str, role: &str, label: &str, frame: (f64, f64, f64, f64)) -> UiElementNode {
    UiElementNode {
        ref_id: ref_id.into(),
        role: role.into(),
        identifier: String::new(),
        label: label.into(),
        value: String::new(),
        enabled: true,
        focused: false,
        selected: false,
        x: frame.0,
        y: frame.1,
        width: frame.2,
        height: frame.3,
        depth: 1,
    }
}

fn trunc_check(rep: &SimAssertReport) -> &SimAssertCheck {
    rep.checks
        .iter()
        .find(|c| c.kind == "no_truncation")
        .unwrap()
}

#[test]
fn no_truncation_skips_text_covered_by_a_later_layer() {
    // A text under an alert reads as the alert's text; it is not on screen to check.
    let tree = sample_tree();
    let spec = SimAssertSpec {
        no_truncation: true,
        ..Default::default()
    };
    let scan = covering("e3");
    let ocr = ScreenOcr::Read(crate::text_ocr::OcrPage {
        lines: vec![
            ocr_line("Order #42 Ready", 18.0, 66.0, 150.0, 20.0),
            ocr_line("Allow notifications?", 18.0, 97.0, 200.0, 18.0),
        ],
    });
    let rep = evaluate_sim_assertions_with(
        "SIM-1",
        &spec,
        &SimAssertEvidence {
            tree: Some(&tree),
            occlusion: Some(&scan),
            ocr: Some(&ocr),
            ..Default::default()
        },
    );
    let check = trunc_check(&rep);
    assert!(rep.ok, "{}", render_sim_assert_human(&rep));
    let cov = check.coverage.as_ref().unwrap();
    assert_eq!((cov.checked_text_count, cov.unchecked_text_count), (1, 0));
    assert!(check.detail.contains("1 covered"), "{}", check.detail);
}

#[test]
fn no_truncation_treats_links_as_controls_and_skips_edge_slivers() {
    let tree = UiTreeSnapshot {
        udid: "SIM-1".into(),
        viewport_width: 393.0,
        viewport_height: 852.0,
        element_count: 4,
        elements: vec![
            node("e1", "StaticText", "Settings", (16.0, 100.0, 120.0, 24.0)),
            // An icon link whose label names the icon: nothing to read, not unchecked text.
            node("e2", "Link", "Open help center", (340.0, 100.0, 30.0, 30.0)),
            // A row scrolled under the bottom edge: 5pt of it shows.
            node(
                "e3",
                "StaticText",
                "Footer note",
                (16.0, 847.0, 200.0, 20.0),
            ),
            // A row cut by the top edge with 30% of it showing.
            node("e4", "StaticText", "Header row", (16.0, -14.0, 200.0, 20.0)),
        ],
    };
    let spec = SimAssertSpec {
        no_truncation: true,
        ..Default::default()
    };
    let rep = with_ocr(
        &tree,
        &spec,
        vec![ocr_line("Settings", 18.0, 102.0, 80.0, 20.0)],
    );
    let check = trunc_check(&rep);
    assert!(rep.ok, "{}", render_sim_assert_human(&rep));
    let cov = check.coverage.as_ref().unwrap();
    assert_eq!((cov.checked_text_count, cov.unchecked_text_count), (1, 0));
    assert!(check.detail.contains("2 edge sliver"), "{}", check.detail);
}

#[test]
fn no_truncation_reads_both_sides_of_a_labeled_content_row() {
    // SwiftUI `LabeledContent("Name", value: "John Appleseed")` inside a Form: Vision returns
    // one line for the whole row.
    let tree = UiTreeSnapshot {
        udid: "SIM-1".into(),
        viewport_width: 393.0,
        viewport_height: 852.0,
        element_count: 2,
        elements: vec![
            node("e1", "StaticText", "Name", (36.0, 120.0, 46.0, 22.0)),
            node(
                "e2",
                "StaticText",
                "John Appleseed",
                (240.0, 120.0, 117.0, 22.0),
            ),
        ],
    };
    let spec = SimAssertSpec {
        no_truncation: true,
        strict_coverage: true,
        ..Default::default()
    };
    let rep = with_ocr(
        &tree,
        &spec,
        vec![ocr_line("Name John Appleseed", 36.0, 121.0, 321.0, 20.0)],
    );
    assert!(rep.ok, "{}", render_sim_assert_human(&rep));
}

/// Every branch of the `--no-truncation` verdict.
#[test]
fn truncation_verdict_table() {
    use TruncationVerdict as V;
    let tally = |offenders: usize, texts: usize, read: usize, unread: usize, ocr: OcrReading| {
        TruncationTally {
            tree_captured: true,
            offenders: (0..offenders).map(|i| format!("o{i}")).collect(),
            text_count: texts,
            read_count: read,
            unread: (0..unread).map(|i| format!("u{i}")).collect(),
            ocr,
            tree_empty: false,
            ocr_text_lines: 0,
        }
    };
    let read = || OcrReading::Read;
    let gone = || OcrReading::Unavailable("swiftc missing".into());
    let rows: Vec<(TruncationTally, bool, V)> = vec![
        (
            TruncationTally {
                tree_captured: false,
                ..tally(0, 0, 0, 0, OcrReading::NotTaken)
            },
            false,
            V::NoTree,
        ),
        // Real offenders fail even when OCR could not run, and in strict mode.
        (tally(1, 3, 0, 0, gone()), false, V::Truncated),
        (tally(2, 3, 1, 2, read()), true, V::Truncated),
        (tally(0, 0, 0, 0, gone()), false, V::NoText),
        (tally(0, 3, 0, 0, gone()), false, V::Blind),
        (tally(0, 3, 0, 0, OcrReading::NotTaken), false, V::Blind),
        // OCR ran but matched nothing: blind, not a pass.
        (tally(0, 3, 0, 3, read()), false, V::Blind),
        (tally(0, 3, 2, 1, read()), false, V::Partial),
        (tally(0, 3, 2, 1, read()), true, V::PartialStrict),
        (tally(0, 3, 3, 0, read()), true, V::Full),
        (tally(0, 3, 3, 0, read()), false, V::Full),
        // An empty tree is blind unless OCR read no text below the status bar.
        (
            TruncationTally {
                tree_empty: true,
                ocr_text_lines: 4,
                ..tally(0, 0, 0, 0, read())
            },
            false,
            V::Blind,
        ),
        (
            TruncationTally {
                tree_empty: true,
                ..tally(0, 0, 0, 0, gone())
            },
            false,
            V::Blind,
        ),
        (
            TruncationTally {
                tree_empty: true,
                ..tally(0, 0, 0, 0, read())
            },
            false,
            V::NoText,
        ),
        // A tree with elements but no text (icons only) has no text to check.
        (
            TruncationTally {
                ocr_text_lines: 4,
                ..tally(0, 0, 0, 0, read())
            },
            false,
            V::NoText,
        ),
    ];
    for (t, strict, want) in rows {
        assert_eq!(
            truncation_verdict(&t, strict),
            want,
            "{t:?} strict={strict}"
        );
    }
    // What each verdict means for the check: (passed, not_checked).
    for (v, want) in [
        (V::NoTree, (false, true)),
        (V::Truncated, (false, false)),
        (V::NoText, (true, false)),
        (V::Blind, (false, true)),
        (V::Partial, (true, false)),
        (V::PartialStrict, (false, true)),
        (V::Full, (true, false)),
    ] {
        assert_eq!(v.outcome(), want, "{v:?}");
    }
}

#[test]
fn partial_ocr_coverage_passes_by_default_and_fails_closed_with_strict_coverage() {
    let tree = sample_tree();
    let mut spec = SimAssertSpec {
        no_truncation: true,
        ..Default::default()
    };
    let lines = vec![ocr_line("Order #42 Ready", 18.0, 66.0, 150.0, 20.0)];
    let rep = with_ocr(&tree, &spec, lines.clone());
    assert!(rep.ok, "{}", render_sim_assert_human(&rep));
    let check = trunc_check(&rep);
    assert!(check.passed && !check.not_checked);
    let doc = serde_json::to_value(&rep).unwrap();
    assert_eq!(doc["checks"][0]["checked_text_count"], 1);
    assert_eq!(doc["checks"][0]["unchecked_text_count"], 1);
    assert!(doc["checks"][0]["unchecked_elements"][0]
        .as_str()
        .unwrap()
        .contains("[e3]"));
    let back: SimAssertReport = serde_json::from_value(doc).unwrap();
    assert_eq!(back.checks[0].coverage, check.coverage);
    let human = render_sim_assert_human(&rep);
    assert!(
        human.contains("checked 1 of 2 text element(s)") && human.contains("[e3]"),
        "{human}"
    );
    // Checks without coverage keep their JSON shape and read back without it.
    let crash_only = evaluate_sim_assertions(
        "SIM-1",
        &SimAssertSpec {
            no_crashes: true,
            ..Default::default()
        },
        None,
        &[],
        &[],
    );
    let doc = serde_json::to_value(&crash_only).unwrap();
    assert!(doc["checks"][0].get("checked_text_count").is_none());
    let back: SimAssertReport = serde_json::from_value(doc).unwrap();
    assert_eq!(back.checks[0].coverage, None);

    spec.strict_coverage = true;
    let rep = with_ocr(&tree, &spec, lines);
    assert!(!rep.ok);
    let check = trunc_check(&rep);
    assert!(!check.passed && check.not_checked, "{check:?}");
    assert!(
        check.detail.contains("--strict-coverage"),
        "{}",
        check.detail
    );
}

/// Seen on a real simulator: the accessibility tree read no elements while the app drew a full
/// Form, and the check passed as "no text on screen".
#[test]
fn an_empty_tree_on_a_screen_with_text_is_not_checked() {
    let empty = UiTreeSnapshot {
        udid: "SIM-1".into(),
        viewport_width: 402.0,
        viewport_height: 874.0,
        element_count: 0,
        elements: Vec::new(),
    };
    let spec = SimAssertSpec {
        no_truncation: true,
        ..Default::default()
    };
    let rep = with_ocr(
        &empty,
        &spec,
        vec![
            ocr_line("11:19", 40.0, 16.0, 40.0, 18.0),
            ocr_line("Name John Appleseed", 28.0, 170.0, 340.0, 20.0),
        ],
    );
    let check = trunc_check(&rep);
    assert!(!rep.ok && check.not_checked && !check.passed, "{check:?}");
    assert!(
        check.detail.contains("accessibility tree is empty"),
        "{}",
        check.detail
    );

    // Only the status bar clock is drawn: a blank screen with nothing to check.
    let rep = with_ocr(
        &empty,
        &spec,
        vec![ocr_line("11:19", 40.0, 16.0, 40.0, 18.0)],
    );
    assert!(rep.ok, "{}", render_sim_assert_human(&rep));

    // Without OCR an empty tree says nothing about the screen.
    let ocr = ScreenOcr::Unavailable("swiftc missing".into());
    let rep = evaluate_sim_assertions_with(
        "SIM-1",
        &spec,
        &SimAssertEvidence {
            tree: Some(&empty),
            ocr: Some(&ocr),
            ..Default::default()
        },
    );
    assert!(!rep.ok && trunc_check(&rep).not_checked);
}

fn sliver(y: f64, h: f64) -> UiElementNode {
    node("e1", "StaticText", "Footer", (16.0, y, 100.0, h))
}

#[test]
fn edge_sliver_below_eight_points_is_skipped() {
    // 20 pt tall and cut by the top edge with 7.9 pt visible.
    assert!(is_edge_sliver(&sliver(-12.1, 20.0), 393.0, 852.0));
}

#[test]
fn edge_sliver_at_eight_point_one_is_read() {
    assert!(!is_edge_sliver(&sliver(-11.9, 20.0), 393.0, 852.0));
}

#[test]
fn edge_sliver_with_34_percent_visible_is_skipped() {
    // 100 pt tall, 34 pt visible: tall enough, too little of it on screen.
    assert!(is_edge_sliver(&sliver(-66.0, 100.0), 393.0, 852.0));
}

#[test]
fn edge_sliver_with_36_percent_visible_is_read() {
    assert!(!is_edge_sliver(&sliver(-64.0, 100.0), 393.0, 852.0));
    // Cut by the bottom edge the same way.
    assert!(!is_edge_sliver(&sliver(852.0 - 36.0, 100.0), 393.0, 852.0));
    assert!(is_edge_sliver(&sliver(852.0 - 34.0, 100.0), 393.0, 852.0));
}

/// The subtitle is drawn cut; the only difference between the two tests is the cover.
fn cut_subtitle_report(scan: Option<&OcclusionScan>) -> SimAssertReport {
    let tree = sample_tree();
    let ocr = ScreenOcr::Read(crate::text_ocr::OcrPage {
        lines: vec![
            ocr_line("Order #42 Ready", 18.0, 66.0, 150.0, 20.0),
            ocr_line("Pickup at 5:3…", 18.0, 97.0, 150.0, 18.0),
        ],
    });
    evaluate_sim_assertions_with(
        "SIM-1",
        &SimAssertSpec {
            no_truncation: true,
            ..Default::default()
        },
        &SimAssertEvidence {
            tree: Some(&tree),
            occlusion: scan,
            ocr: Some(&ocr),
            ..Default::default()
        },
    )
}

#[test]
fn a_cut_text_under_a_later_layer_is_skipped() {
    let scan = covering("e3");
    let rep = cut_subtitle_report(Some(&scan));
    assert!(rep.ok, "{}", render_sim_assert_human(&rep));
    assert!(trunc_check(&rep).detail.contains("skipped 1 covered"));
}

#[test]
fn a_cut_text_not_covered_fails() {
    let scan = covering("e2");
    let rep = cut_subtitle_report(Some(&scan));
    let check = trunc_check(&rep);
    assert!(!check.passed && !check.not_checked, "{check:?}");
    assert!(check.detail.contains("[e3]"), "{}", check.detail);
}

fn lone_text_report(role: &str, drawn: Option<&str>) -> SimAssertReport {
    let tree = UiTreeSnapshot {
        udid: "SIM-1".into(),
        viewport_width: 393.0,
        viewport_height: 852.0,
        element_count: 1,
        elements: vec![node(
            "e1",
            role,
            "Privacy policy",
            (16.0, 700.0, 140.0, 24.0),
        )],
    };
    let lines = drawn
        .map(|t| vec![ocr_line(t, 18.0, 702.0, 120.0, 20.0)])
        .unwrap_or_default();
    with_ocr(
        &tree,
        &SimAssertSpec {
            no_truncation: true,
            ..Default::default()
        },
        lines,
    )
}

#[test]
fn an_unread_link_is_a_control_not_unchecked_text() {
    let rep = lone_text_report("Link", None);
    assert!(rep.ok, "{}", render_sim_assert_human(&rep));
    assert_eq!(
        trunc_check(&rep)
            .coverage
            .as_ref()
            .unwrap()
            .unchecked_text_count,
        0
    );
}

#[test]
fn an_unread_static_text_is_not_checked() {
    let rep = lone_text_report("StaticText", None);
    let check = trunc_check(&rep);
    assert!(!rep.ok && check.not_checked, "{check:?}");
}

#[test]
fn a_link_drawn_cut_still_fails() {
    let rep = lone_text_report("Link", Some("Privacy po…"));
    let check = trunc_check(&rep);
    assert!(!check.passed && !check.not_checked, "{check:?}");
}

/// Real `xcloom sim tree --json` and real `xcloom-ocr` output of one iOS 27.3 screen (see the
/// fixture's `header`): a Form of LabeledContent rows, HStack rows whose two sides Vision read
/// as two lines, and a `lineLimit(1)` address drawn cut.
const RECORDED_SCREEN: &str =
    include_str!("../tests/fixtures/no-truncation/bench-showcase-account-ios27.3.json");

fn recorded_screen() -> (UiTreeSnapshot, OcclusionScan, crate::text_ocr::OcrPage) {
    let doc: serde_json::Value = serde_json::from_str(RECORDED_SCREEN).unwrap();
    let tree: UiTreeSnapshot = serde_json::from_value(doc["tree"].clone()).unwrap();
    let occlusion: OcclusionScan = serde_json::from_value(doc["occlusion"].clone()).unwrap();
    let tool = &doc["ocr_tool_output"];
    let page_px =
        crate::text_ocr::parse_ocr_tool_output(&serde_json::to_vec(tool).unwrap()).unwrap();
    let scale = crate::text_ocr::screenshot_scale(
        tool["width_px"].as_f64().unwrap() as u32,
        tool["height_px"].as_f64().unwrap() as u32,
        tree.viewport_width,
        tree.viewport_height,
    )
    .unwrap();
    let page = crate::text_ocr::page_in_points(page_px, scale).unwrap();
    (tree, occlusion, page)
}

fn evaluate_recorded(
    tree: &UiTreeSnapshot,
    scan: &OcclusionScan,
    page: &crate::text_ocr::OcrPage,
) -> SimAssertReport {
    let ocr = ScreenOcr::Read(page.clone());
    evaluate_sim_assertions_with(
        "SIM-1",
        &SimAssertSpec {
            no_truncation: true,
            ..Default::default()
        },
        &SimAssertEvidence {
            tree: Some(tree),
            occlusion: Some(scan),
            ocr: Some(&ocr),
            ..Default::default()
        },
    )
}

#[test]
fn recorded_ios27_screen_fails_on_the_cut_address_only() {
    let (tree, scan, page) = recorded_screen();
    assert_eq!((tree.element_count, page.lines.len()), (17, 27));
    // Vision read the HStack row's two sides as two lines on the same row.
    let owner = page.lines.iter().find(|l| l.text == "Owner").unwrap();
    let rivera = page
        .lines
        .iter()
        .find(|l| l.text == "Maria Rivera")
        .unwrap();
    assert!((owner.y - rivera.y).abs() < 4.0 && rivera.x > owner.x + owner.w);

    let rep = evaluate_recorded(&tree, &scan, &page);
    let check = trunc_check(&rep);
    assert!(!rep.ok && !check.passed && !check.not_checked, "{check:?}");
    assert!(
        check
            .detail
            .starts_with("1 layout/truncation issue(s): [e16]")
            && check
                .detail
                .contains("drawn as \"1 Infinite Loop, Cupertino, Califo...\""),
        "{}",
        check.detail
    );
    // Every other text on the screen reads in full, both sides of each row included.
    let (vw, vh) = (tree.viewport_width, tree.viewport_height);
    for el in tree
        .elements
        .iter()
        .filter(|e| TEXT_ROLES.contains(&e.role.as_str()) && e.ref_id != "e16")
    {
        let drawn = read_drawn_text(&page, &screen_text(el, vw, vh));
        assert!(
            matches!(drawn, DrawnText::Fits { .. }),
            "{}: {drawn:?}",
            el.concise_tag()
        );
    }
}

#[test]
fn recorded_ios27_screen_without_the_cut_row_passes_with_every_text_read() {
    let (mut tree, scan, page) = recorded_screen();
    tree.elements
        .retain(|e| e.ref_id != "e15" && e.ref_id != "e16");
    tree.element_count = tree.elements.len();
    let rep = evaluate_recorded(&tree, &scan, &page);
    let check = trunc_check(&rep);
    assert!(rep.ok, "{}", render_sim_assert_human(&rep));
    let cov = check.coverage.as_ref().unwrap();
    assert_eq!((cov.checked_text_count, cov.unchecked_text_count), (13, 0));
}

#[test]
fn coverage_counts_cut_texts_as_checked() {
    // Three texts: one read in full, one drawn cut, one not read at all.
    let tree = UiTreeSnapshot {
        udid: "SIM-1".into(),
        viewport_width: 393.0,
        viewport_height: 852.0,
        element_count: 3,
        elements: vec![
            node("e1", "StaticText", "Settings", (16.0, 100.0, 120.0, 24.0)),
            node(
                "e2",
                "StaticText",
                "Pickup at 5:30 PM",
                (16.0, 140.0, 200.0, 24.0),
            ),
            node(
                "e3",
                "StaticText",
                "Faint caption",
                (16.0, 180.0, 200.0, 24.0),
            ),
        ],
    };
    let rep = with_ocr(
        &tree,
        &SimAssertSpec {
            no_truncation: true,
            ..Default::default()
        },
        vec![
            ocr_line("Settings", 18.0, 102.0, 80.0, 20.0),
            ocr_line("Pickup at 5:3…", 18.0, 142.0, 150.0, 20.0),
        ],
    );
    let check = trunc_check(&rep);
    assert!(!check.passed, "{check:?}");
    let cov = check.coverage.as_ref().unwrap();
    assert_eq!((cov.checked_text_count, cov.unchecked_text_count), (2, 1));
    let human = render_sim_assert_human(&rep);
    assert!(human.contains("checked 2 of 3 text element(s)"), "{human}");
}
