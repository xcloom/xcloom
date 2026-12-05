use super::*;
use crate::tree::{parse_ax_tree, UiTreeFilterOptions};
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering};

fn node(kind: &str, label: &str, frame: (f64, f64, f64, f64), children: Vec<Value>) -> Value {
    json!({
        "type": kind,
        "AXLabel": if label.is_empty() { Value::Null } else { json!(label) },
        "frame": {"x": frame.0, "y": frame.1, "width": frame.2, "height": frame.3},
        "pid": 42,
        "children": children,
    })
}

fn main_layer() -> Value {
    node(
        "Group",
        "",
        (0.0, 0.0, 402.0, 874.0),
        vec![
            node("Button", "Details", (20.0, 148.0, 38.0, 44.0), vec![]),
            node(
                "StaticText",
                "Save draft",
                (20.0, 721.0, 362.0, 62.0),
                vec![],
            ),
        ],
    )
}

fn sheet_content() -> Value {
    node(
        "Group",
        "",
        (0.0, 132.0, 402.0, 734.0),
        vec![node(
            "Button",
            "Continue",
            (24.0, 728.0, 354.0, 62.0),
            vec![],
        )],
    )
}

fn sheet_layer() -> Value {
    node(
        "Group",
        "",
        (0.0, 0.0, 402.0, 874.0),
        vec![
            // Dimming view: an oversized leaf covering the whole screen.
            node("Group", "", (-402.0, -874.0, 1206.0, 2622.0), vec![]),
            node(
                "Group",
                "",
                (0.0, 62.0, 402.0, 812.0),
                vec![
                    node("Button", "Close", (20.0, 82.0, 58.0, 36.0), vec![]),
                    sheet_content(),
                ],
            ),
        ],
    )
}

fn app(layers: Vec<Value>) -> String {
    json!([node(
        "Application",
        "Sample",
        (0.0, 0.0, 402.0, 874.0),
        vec![node("Group", "", (0.0, 0.0, 402.0, 874.0), layers)]
    )])
    .to_string()
}

fn parse(raw: &str) -> ParsedAxTree {
    parse_ax_tree("SIM-1", raw, UiTreeFilterOptions::default()).unwrap()
}

fn ref_of(parsed: &ParsedAxTree, label: &str) -> String {
    parsed
        .snapshot
        .elements
        .iter()
        .find(|e| e.label == label)
        .unwrap()
        .ref_id
        .clone()
}

#[test]
fn elements_under_a_sheet_are_covered_and_sheet_elements_are_not_tested() {
    let parsed = parse(&app(vec![main_layer(), sheet_layer()]));
    let calls = AtomicUsize::new(0);
    let scan = scan_occlusion(&parsed, |_x, _y| {
        calls.fetch_add(1, Ordering::SeqCst);
        // Every point under the sheet hits the sheet's content group.
        Ok(json!([sheet_content()]))
    });
    assert_eq!(scan.status, "checked");
    // Only the two main-layer elements are hit-tested.
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(scan.hit_tests, 2);
    let details = ref_of(&parsed, "Details");
    let by = scan
        .covered_by(&details)
        .expect("Details is under the sheet");
    assert!(
        by.contains("Group") && by.contains("(0,132 402x734)"),
        "{by}"
    );
    assert!(scan.covered_by(&ref_of(&parsed, "Close")).is_none());
    assert!(scan.covered_by(&ref_of(&parsed, "Continue")).is_none());

    let text = format_compact_tree_with_occlusion(&parsed.snapshot, &scan);
    assert!(text.contains("label=\"Details\""));
    assert!(text.contains("[covered by Group"), "{text}");
    assert!(text.contains("2 element(s) are covered"), "{text}");
    let doc = ui_tree_json(&parsed.snapshot, &scan).unwrap();
    let details_doc = doc["elements"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["label"] == "Details")
        .unwrap();
    assert!(details_doc["covered_by"].as_str().is_some());
    assert_eq!(doc["occlusion"]["status"], "checked");
}

#[test]
fn hit_on_the_element_itself_or_its_child_is_not_covered() {
    let parsed = parse(&app(vec![main_layer(), sheet_layer()]));
    // A sheet with background interaction enabled: the hit test returns the element underneath.
    let scan = scan_occlusion(&parsed, |_x, y| {
        Ok(if y < 300.0 {
            json!([node("Button", "Details", (20.0, 148.0, 38.0, 44.0), vec![])])
        } else {
            json!([node(
                "StaticText",
                "Save draft",
                (20.0, 721.0, 362.0, 62.0),
                vec![]
            )])
        })
    });
    assert_eq!(scan.status, "checked");
    assert!(scan.covered.is_empty(), "{:?}", scan.covered);
}

#[test]
fn single_layer_trees_run_no_hit_tests() {
    let parsed = parse(&app(vec![main_layer()]));
    let scan = scan_occlusion(&parsed, |_x, _y| -> Result<Value> {
        panic!("no hit test expected for a single layer")
    });
    assert_eq!(scan.status, "single_layer");
    assert_eq!(scan.hit_tests, 0);
}

#[test]
fn a_keyboard_layer_only_tests_elements_under_its_keys() {
    let keyboard = node(
        "Group",
        "",
        (0.0, 0.0, 402.0, 874.0),
        vec![node(
            "Group",
            "",
            (0.0, 545.0, 402.0, 329.0),
            vec![node("Button", "q", (5.0, 597.0, 39.0, 54.0), vec![]), {
                let mut space = node("Button", "space", (103.0, 700.0, 197.0, 100.0), vec![]);
                space["AXUniqueId"] = json!("space");
                space
            }],
        )],
    );
    let parsed = parse(&app(vec![main_layer(), keyboard]));
    let calls = AtomicUsize::new(0);
    let scan = scan_occlusion(&parsed, |_x, _y| {
        calls.fetch_add(1, Ordering::SeqCst);
        let mut space = node("Button", "space", (103.0, 700.0, 197.0, 100.0), vec![]);
        space["AXUniqueId"] = json!("space");
        Ok(json!([space]))
    });
    // "Details" at y=170 lies above every key; only the text at y=752 is tested.
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let save = ref_of(&parsed, "Save draft");
    assert!(scan.covered_by(&save).unwrap().contains("id=\"space\""));
}

#[test]
fn system_ui_from_another_process_covers_and_failed_hit_tests_are_reported() {
    let parsed = parse(&app(vec![main_layer(), sheet_layer()]));
    let scan = scan_occlusion(&parsed, |_x, y| {
        if y < 300.0 {
            let mut alert = node(
                "Alert",
                "Allow notifications?",
                (20.0, 100.0, 362.0, 400.0),
                vec![],
            );
            alert["pid"] = json!(7);
            Ok(json!([alert]))
        } else {
            anyhow::bail!("axe timed out")
        }
    });
    assert_eq!(scan.status, "checked");
    let details = ref_of(&parsed, "Details");
    assert!(scan.covered_by(&details).unwrap().contains("system UI"));
    assert!(scan.reason.as_deref().unwrap().contains("axe timed out"));

    let all_fail = scan_occlusion(&parsed, |_x, _y| -> Result<Value> {
        anyhow::bail!("no axe")
    });
    assert_eq!(all_fail.status, "unavailable");
    assert_eq!(all_fail.hit_tests, 2);
}

#[test]
fn a_covering_container_settles_later_candidates_without_their_own_hit_test() {
    let buttons: Vec<Value> = (0..12)
        .map(|i| {
            node(
                "Button",
                &format!("Row {i}"),
                (20.0, 140.0 + 50.0 * f64::from(i), 200.0, 44.0),
                vec![],
            )
        })
        .collect();
    let main = node("Group", "", (0.0, 0.0, 402.0, 874.0), buttons);
    let parsed = parse(&app(vec![main, sheet_layer()]));
    let calls = AtomicUsize::new(0);
    let scan = scan_occlusion(&parsed, |_x, _y| {
        calls.fetch_add(1, Ordering::SeqCst);
        Ok(json!([sheet_content()]))
    });
    // One round of eight hit tests; the other four rows lie inside the covering group.
    assert_eq!(calls.load(Ordering::SeqCst), 8);
    assert_eq!(scan.hit_tests, 8);
    assert_eq!(scan.covered.len(), 12, "{:?}", scan.covered);
}

fn icon(label: &str, x: f64, y: f64) -> Value {
    let mut b = node("Button", label, (x, y, 68.0, 91.0), vec![]);
    b["AXUniqueId"] = json!(label);
    b
}

/// A home screen: one page of icons, then later windows that hold only empty full-screen
/// groups and the status bar.
fn home_screen() -> ParsedAxTree {
    let page = node(
        "Group",
        "",
        (0.0, 0.0, 402.0, 874.0),
        vec![
            icon("Fitness", 28.0, 88.0),
            icon("Watch", 121.0, 88.0),
            icon("Notes", 28.0, 188.0),
            icon("Sample", 306.0, 188.0),
        ],
    );
    let empty = node(
        "Group",
        "",
        (0.0, 0.0, 402.0, 874.0),
        vec![node("Group", "", (0.0, 0.0, 402.0, 874.0), vec![])],
    );
    let status = node(
        "Group",
        "",
        (0.0, 0.0, 402.0, 54.0),
        vec![node("StaticText", "9:41", (51.0, 22.0, 46.0, 20.0), vec![])],
    );
    let window = |layer: Value| node("Group", "", (0.0, 0.0, 402.0, 874.0), vec![layer]);
    parse(
        &json!([node(
            "Application",
            " ",
            (0.0, 0.0, 402.0, 874.0),
            vec![window(page), window(empty), window(status)]
        )])
        .to_string(),
    )
}

#[test]
fn home_screen_icons_side_by_side_never_cover_each_other() {
    let parsed = home_screen();
    // SpringBoard's hit test can return the neighbouring icon of the same page, or a node of a
    // later window whose frame does not contain the point.
    let scan = scan_occlusion(&parsed, |x, y| {
        Ok(if y < 180.0 && x < 100.0 {
            json!([icon("Watch", 121.0, 88.0)])
        } else if y < 180.0 {
            json!([icon("Fitness", 28.0, 88.0)])
        } else if x > 300.0 {
            json!([node("StaticText", "9:41", (51.0, 22.0, 46.0, 20.0), vec![])])
        } else {
            json!([icon("Sample", 306.0, 188.0)])
        })
    });
    assert_eq!(scan.status, "checked");
    assert!(scan.hit_tests > 0);
    assert!(scan.covered.is_empty(), "{:?}", scan.covered);

    let spec = crate::assert::SimAssertSpec {
        exists: vec!["label:Sample".into(), "label:Fitness".into()],
        ..Default::default()
    };
    let report = crate::assert::evaluate_sim_assertions_with(
        "SIM-1",
        &spec,
        &crate::assert::SimAssertEvidence {
            tree: Some(&parsed.snapshot),
            occlusion: Some(&scan),
            ..Default::default()
        },
    );
    assert!(report.ok, "{:?}", report.checks);
}

#[test]
fn a_later_layer_node_covers_only_when_its_frame_holds_the_centre() {
    let parsed = parse(&app(vec![main_layer(), sheet_layer()]));
    // The hit test returns the sheet's Close button, far from both main-layer elements.
    let scan = scan_occlusion(&parsed, |_x, _y| {
        Ok(json!([node(
            "Button",
            "Close",
            (20.0, 82.0, 58.0, 36.0),
            vec![]
        )]))
    });
    assert!(scan.covered.is_empty(), "{:?}", scan.covered);
}

#[test]
fn label_selector_takes_the_sheet_row_not_the_same_label_behind_the_sheet() {
    // `.sheet` open over a screen that shows the same name: the tap must land on the sheet row.
    let main = node(
        "Group",
        "",
        (0.0, 0.0, 402.0, 874.0),
        vec![node(
            "StaticText",
            "Alex",
            (20.0, 830.0, 100.0, 20.0),
            vec![],
        )],
    );
    let sheet_group = node(
        "Group",
        "",
        (0.0, 400.0, 402.0, 474.0),
        vec![
            node("StaticText", "Sam", (20.0, 830.0, 100.0, 20.0), vec![]),
            node("StaticText", "Alex", (20.0, 600.0, 100.0, 20.0), vec![]),
        ],
    );
    let sheet = node(
        "Group",
        "",
        (0.0, 0.0, 402.0, 874.0),
        vec![sheet_group.clone()],
    );
    let parsed = parse(&app(vec![main, sheet]));
    let covered = under_later_layer_indices(&parsed).expect("two layers");
    let behind = parsed
        .snapshot
        .elements
        .iter()
        .position(|e| e.label == "Alex" && e.y == 830.0)
        .unwrap();
    assert_eq!(covered, vec![behind]);

    let snap = &parsed.snapshot;
    let alexes: Vec<usize> = crate::selector::on_screen_match_indices("label:Alex", snap);
    let scan = scan_elements(&parsed, &alexes, |_x, y| {
        Ok(if y > 800.0 {
            json!([sheet_group.clone()])
        } else {
            json!([node(
                "StaticText",
                "Alex",
                (20.0, 600.0, 100.0, 20.0),
                vec![]
            )])
        })
    });
    let pick = |sel: &str, scan: Option<&OcclusionScan>| {
        crate::selector::resolve(sel, Some(snap), scan, Default::default())
    };
    assert_eq!(pick("label:Alex", Some(&scan)).unwrap().point.1, 610.0);
    // The covered row is not counted.
    assert!(pick("label:Alex#2", Some(&scan)).is_err());
    // Without occlusion data both rows count, and the selector is ambiguous.
    let err = pick("label:Alex", None).unwrap_err();
    assert_eq!(
        crate::error::SimError::find(&err).map(|e| e.code.as_str()),
        Some("ambiguous_selector")
    );
}
