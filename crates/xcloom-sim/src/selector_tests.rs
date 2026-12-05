//! Selector resolution against accessibility output captured from the `select-probe` fixture app
//! (`tests/fixtures/select-probe`) on an iOS 27.3 iPhone Duo simulator: `axe`-free native trees
//! (`ax::describe_ui_json`), native hit-test results at the centre of the button with identifier
//! `main.continue.a`, and the in-app inspector's `/views` with the sheet open.

use super::*;
use crate::error::SimError;
use crate::occlusion::{check_cached_element, scan_elements, scan_occlusion, CachedCheck};
use crate::tree::{parse_ax_tree, ParsedAxTree, UiTreeFilterOptions};
use crate::view_inspector::{inspector_hierarchy_to_parsed_ax_tree, parse_in_app_tree_json};
use serde_json::Value;
use std::sync::atomic::{AtomicUsize, Ordering};

const COVER_MAIN: &str = include_str!("../tests/fixtures/select-probe/cover-main.json");
const COVER_SHEET: &str = include_str!("../tests/fixtures/select-probe/cover-sheet.json");
const COVER_ALERT: &str = include_str!("../tests/fixtures/select-probe/cover-alert.json");
const COVER_DIALOG: &str = include_str!("../tests/fixtures/select-probe/cover-dialog.json");
const COVER_MODAL_CARD: &str = include_str!("../tests/fixtures/select-probe/cover-modal-card.json");
const INNER_SHEET: &str = include_str!("../tests/fixtures/select-probe/inner-sheet.json");
const INSPECTOR_SHEET: &str =
    include_str!("../tests/fixtures/select-probe/inspector-views-sheet.json");
const HIT_SHEET: &str =
    include_str!("../tests/fixtures/select-probe/hit-sheet-at-main-continue-a.json");
const HIT_DIALOG: &str =
    include_str!("../tests/fixtures/select-probe/hit-dialog-at-main-continue-a.json");
const HIT_MODAL_CARD: &str =
    include_str!("../tests/fixtures/select-probe/hit-modalcard-at-main-continue-a.json");
const HIT_OVERLAY: &str =
    include_str!("../tests/fixtures/select-probe/hit-overlay-at-main-continue-a.json");

fn parse(raw: &str) -> ParsedAxTree {
    parse_ax_tree("SIM-1", raw, UiTreeFilterOptions::default()).unwrap()
}

fn json(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap()
}

fn code(err: &anyhow::Error) -> Option<&str> {
    SimError::find(err).map(|e| e.code.as_str())
}

fn by_id<'a>(snap: &'a UiTreeSnapshot, id: &str) -> &'a UiElementNode {
    snap.elements.iter().find(|e| e.identifier == id).unwrap()
}

/// The hit test of the live sheet screen: the sheet's own elements hit themselves, every point
/// of the screen behind it hits the dismiss region (as captured at `main.continue.a`).
fn sheet_hit(sheet: &UiTreeSnapshot) -> impl Fn(f64, f64) -> anyhow::Result<Value> + Sync + '_ {
    move |x, y| {
        let own = sheet.elements.iter().rev().find(|e| {
            e.role != "Application"
                && e.identifier != "PopoverDismissRegion"
                && x >= e.x
                && x <= e.x + e.width
                && y >= e.y
                && y <= e.y + e.height
        });
        Ok(match own {
            Some(e) => serde_json::json!({
                "type": e.role, "AXLabel": e.label, "AXUniqueId": e.identifier, "pid": 67148,
                "frame": {"x": e.x, "y": e.y, "width": e.width, "height": e.height},
            }),
            None => json(HIT_SHEET),
        })
    }
}

#[test]
fn merging_the_inspector_keeps_one_path_per_element() {
    let hier = parse_in_app_tree_json(&json(INSPECTOR_SHEET))
        .expect("the inspector writes some flags as 0/1; they must still parse");
    assert_eq!(hier.views.len(), 16);
    let mut parsed = parse(COVER_SHEET);
    let ax_count = parsed.snapshot.elements.len();
    parsed.merge_inspector(&hier, UiTreeFilterOptions::default());
    assert!(parsed.snapshot.elements.len() > ax_count);
    assert_eq!(parsed.paths.len(), parsed.snapshot.elements.len());
    // Accessibility elements keep their paths; inspector-only ones have none.
    assert!(parsed.paths[..ax_count].iter().all(|p| !p.is_empty()));
    assert!(parsed.paths[ax_count..].iter().all(Vec::is_empty));

    let scan = scan_occlusion(&parsed, |_x, _y| -> anyhow::Result<Value> {
        panic!("sim tree does not hit-test inspector-only elements")
    });
    assert_eq!(scan.status, "checked", "{scan:?}");
    let inspector_only = &parsed.snapshot.elements[ax_count];
    assert!(
        scan.unchecked_reason(&inspector_only.ref_id).is_some(),
        "{scan:?}"
    );
    assert!(scan.covered_by(&inspector_only.ref_id).is_none());
}

#[test]
fn label_under_an_open_sheet_resolves_to_the_sheet_button() {
    let hier = parse_in_app_tree_json(&json(INSPECTOR_SHEET)).unwrap();
    let mut parsed = parse(COVER_SHEET);
    parsed.merge_inspector(&hier, UiTreeFilterOptions::default());
    let continues = parsed
        .snapshot
        .elements
        .iter()
        .filter(|e| e.label == "Continue")
        .count();
    assert_eq!(continues, 4, "sheet button plus the three behind the sheet");
    let ax_only = parse(COVER_SHEET).snapshot;
    let tree = ActionTree::Live(parsed);
    let r = resolve_action_target(
        "label:Continue",
        &tree,
        SelectOptions::default(),
        sheet_hit(&ax_only),
        || anyhow::bail!("unused"),
    )
    .unwrap();
    assert_eq!(r.node.unwrap().identifier, "sheet.continue");
    // `#2` counts usable matches only: the buttons behind the sheet are not counted.
    let err = resolve_action_target(
        "label:Continue#2",
        &tree,
        SelectOptions::default(),
        sheet_hit(&ax_only),
        || anyhow::bail!("unused"),
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("matched 1 usable element(s), needed #2"),
        "{err:#}"
    );
}

#[test]
fn elements_before_the_dismiss_region_are_behind_it() {
    // When the accessibility tree is unavailable the inspector's views are the tree: the screen,
    // then the dimming view (`PopoverDismissRegion`), then the sheet.
    let hier = parse_in_app_tree_json(&json(INSPECTOR_SHEET)).unwrap();
    let parsed =
        inspector_hierarchy_to_parsed_ax_tree("SIM-1", &hier, UiTreeFilterOptions::default());
    let calls = AtomicUsize::new(0);
    let scan = scan_elements(&parsed, &[], |_x, _y| {
        calls.fetch_add(1, Ordering::SeqCst);
        anyhow::bail!("no hit test expected")
    });
    let behind: Vec<&str> = parsed
        .snapshot
        .elements
        .iter()
        .filter(|e| scan.covered_by(&e.ref_id).is_some())
        .map(|e| e.label.as_str())
        .collect();
    assert!(behind.contains(&"Show Sheet"), "{behind:?}");
    assert_eq!(
        behind.iter().filter(|l| **l == "Continue").count(),
        2,
        "{behind:?}"
    );
    assert!(!behind.contains(&"Close Sheet"));
    let r = resolve(
        "label:Continue",
        Some(&parsed.snapshot),
        Some(&scan),
        SelectOptions::default(),
    )
    .unwrap();
    assert_eq!(r.node.unwrap().y, 441.0);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    // Without the scan both on-screen buttons behind the sheet count too.
    let err = resolve(
        "label:Continue",
        Some(&parsed.snapshot),
        None,
        SelectOptions::default(),
    )
    .unwrap_err();
    assert_eq!(code(&err), Some("ambiguous_selector"));
}

#[test]
fn id_prefix_matches_identifiers_only() {
    let snap = parse(COVER_MAIN).snapshot;
    let err = resolve("id:Continue", Some(&snap), None, SelectOptions::default()).unwrap_err();
    assert!(
        format!("{err:#}").contains("matched 0 element(s)"),
        "{err:#}"
    );
    let r = resolve(
        "id:main.continue.b",
        Some(&snap),
        None,
        SelectOptions::default(),
    )
    .unwrap();
    assert_eq!(r.node.unwrap().identifier, "main.continue.b");
    // A bare word matches identifiers and labels at once.
    let r = resolve(
        "main.continue.b",
        Some(&snap),
        None,
        SelectOptions::default(),
    )
    .unwrap();
    assert_eq!(r.node.unwrap().identifier, "main.continue.b");
    let err = resolve("Continue", Some(&snap), None, SelectOptions::default()).unwrap_err();
    assert_eq!(code(&err), Some("ambiguous_selector"));
}

#[test]
fn two_visible_matches_are_ambiguous_and_list_each_candidate() {
    let snap = parse(COVER_MAIN).snapshot;
    let err = resolve(
        "label:Continue",
        Some(&snap),
        None,
        SelectOptions::default(),
    )
    .unwrap_err();
    assert_eq!(code(&err), Some("ambiguous_selector"));
    let msg = format!("{err:#}");
    let a = by_id(&snap, "main.continue.a");
    let b = by_id(&snap, "main.continue.b");
    assert!(
        msg.contains(&format!(
            "#1 @{} Button \"Continue\" id=\"main.continue.a\" (145,76 93x34)",
            a.ref_id
        )),
        "{msg}"
    );
    assert!(
        msg.contains(&format!("#2 @{} Button \"Continue\"", b.ref_id)),
        "{msg}"
    );
    // The third button is far below the fold: listed as not counted, never as a candidate.
    assert!(!msg.contains("#3"), "{msg}");
    assert!(
        msg.contains("lies outside the screen at (157,2011 69x20)"),
        "{msg}"
    );
}

#[test]
fn nth_and_first_count_only_usable_matches() {
    let snap = parse(COVER_MAIN).snapshot;
    let pick = |sel: &str, first: bool| {
        resolve(sel, Some(&snap), None, SelectOptions { first }).map(|r| r.node.unwrap().identifier)
    };
    assert_eq!(pick("label:Continue#2", false).unwrap(), "main.continue.b");
    assert_eq!(pick("label:Continue", true).unwrap(), "main.continue.a");
    assert_eq!(pick("label:Continue#1", false).unwrap(), "main.continue.a");
    let err = pick("label:Continue#3", false).unwrap_err();
    assert!(
        format!("{err:#}").contains("matched 2 usable element(s), needed #3"),
        "{err:#}"
    );
}

#[test]
fn a_match_found_covered_is_not_counted_and_only_covered_matches_are_occluded() {
    let main = parse(COVER_MAIN);
    let a = by_id(&main.snapshot, "main.continue.a").clone();
    let b = by_id(&main.snapshot, "main.continue.b").clone();
    // `main.continue.a` hit-tests to the confirmation dialog's dismiss region (captured); the
    // others hit themselves.
    let hit = |x: f64, y: f64| -> anyhow::Result<Value> {
        let (ax, ay) = a.center_point();
        if (x - ax).abs() < 1.0 && (y - ay).abs() < 1.0 {
            let mut v = json(HIT_DIALOG);
            v["pid"] = 67148.into();
            return Ok(v);
        }
        let e = main
            .snapshot
            .elements
            .iter()
            .find(|e| (e.center_point().0 - x).abs() < 1.0 && (e.center_point().1 - y).abs() < 1.0)
            .unwrap();
        Ok(serde_json::json!({
            "type": e.role, "AXLabel": e.label, "AXUniqueId": e.identifier, "pid": 67148,
            "frame": {"x": e.x, "y": e.y, "width": e.width, "height": e.height},
        }))
    };
    let tree = ActionTree::Live(main.clone());
    let r = resolve_action_target(
        "label:Continue",
        &tree,
        SelectOptions::default(),
        hit,
        || anyhow::bail!("unused"),
    )
    .unwrap();
    assert_eq!(r.node.unwrap().identifier, b.identifier);
    let err = resolve_action_target(
        "id:main.continue.a",
        &tree,
        SelectOptions::default(),
        hit,
        || anyhow::bail!("unused"),
    )
    .unwrap_err();
    assert_eq!(code(&err), Some("occluded"));
    assert!(
        format!("{err:#}").contains("PopoverDismissRegion"),
        "{err:#}"
    );
}

#[test]
fn a_ref_behind_a_modal_is_occluded_and_nothing_is_resolved() {
    let main = parse(COVER_MAIN).snapshot;
    let a = by_id(&main, "main.continue.a").clone();
    let sel = format!("@{}", a.ref_id);
    let cases: [(&str, anyhow::Result<Value>, &str); 3] = [
        // Alert: the tree lists only the alert and the hit test finds nothing.
        (
            COVER_ALERT,
            Err(anyhow::anyhow!(
                "native accessibility hit test returned nil"
            )),
            "the tree no longer lists the element",
        ),
        // Confirmation dialog: the hit test returns the dismiss region the tree does not list.
        (COVER_DIALOG, Ok(json(HIT_DIALOG)), "PopoverDismissRegion"),
        // `.isModal` card: the hit test returns the card's container.
        (
            COVER_MODAL_CARD,
            Ok(json(HIT_MODAL_CARD)),
            "probe.modalcard",
        ),
    ];
    for (fresh_raw, hit, needle) in cases {
        let fresh = parse(fresh_raw);
        let hit_once = std::sync::Mutex::new(Some(hit));
        let err = resolve_action_target(
            &sel,
            &ActionTree::Cached(main.clone()),
            SelectOptions::default(),
            |_x, _y| hit_once.lock().unwrap().take().expect("one hit test"),
            || Ok(fresh.clone()),
        )
        .unwrap_err();
        assert_eq!(code(&err), Some("occluded"), "{err:#}");
        assert!(format!("{err:#}").contains(needle), "{needle}: {err:#}");
    }
}

#[test]
fn a_ref_still_at_its_point_is_resolved_without_reading_the_tree_again() {
    let main = parse(COVER_MAIN).snapshot;
    let a = by_id(&main, "main.continue.a").clone();
    // Same-window overlay without an accessibility container: the hit test still returns the
    // button (captured), so the check passes; the module docs say this overlay is not visible.
    let r = resolve_action_target(
        &format!("@{}", a.ref_id),
        &ActionTree::Cached(main.clone()),
        SelectOptions::default(),
        |_x, _y| Ok(json(HIT_OVERLAY)),
        || panic!("the tree is not read again when the hit test finds the element"),
    )
    .unwrap();
    assert_eq!(r.node.unwrap().identifier, "main.continue.a");
    assert!(r.unchecked.is_none());
    // A failed tree read leaves the cover unchecked; the ref still resolves.
    let r = resolve_action_target(
        &format!("@{}", a.ref_id),
        &ActionTree::Cached(main),
        SelectOptions::default(),
        |_x, _y| anyhow::bail!("native accessibility hit test timed out"),
        || anyhow::bail!("simulator busy"),
    )
    .unwrap();
    assert!(r.unchecked.unwrap().contains("simulator busy"));
}

#[test]
fn a_ref_still_listed_but_not_hit_is_unchecked_not_covered() {
    let main = parse(COVER_MAIN);
    let mut a = by_id(&main.snapshot, "main.continue.a").clone();
    // A snapshot merged with the inspector can lack (or add) an identifier; it is still the
    // same element.
    a.identifier.clear();
    let check = check_cached_element(
        &a,
        &Err(anyhow::anyhow!(
            "native accessibility hit test returned nil"
        )),
        Ok(&main),
    );
    assert!(matches!(check, CachedCheck::Unchecked(_)), "{check:?}");
}

#[test]
fn the_inner_display_sheet_tree_has_its_own_dismiss_region() {
    let parsed = parse(INNER_SHEET);
    let r = resolve(
        "label:Continue",
        Some(&parsed.snapshot),
        None,
        SelectOptions::default(),
    )
    .unwrap();
    assert_eq!(r.node.unwrap().identifier, "sheet.continue");
    let scan = scan_occlusion(&parsed, |_x, _y| -> anyhow::Result<Value> {
        panic!("no hit test needed")
    });
    assert_eq!(scan.status, "checked");
    assert!(scan.covered.is_empty(), "{scan:?}");
}

#[test]
fn assert_exists_uses_the_same_choice_as_tap() {
    let snap = parse(COVER_MAIN).snapshot;
    let mut spec = crate::assert::SimAssertSpec {
        exists: vec!["label:Continue".into()],
        not_exists: vec!["label:Continue".into()],
        ..Default::default()
    };
    let rep = crate::assert::evaluate_sim_assertions("SIM-1", &spec, Some(&snap), &[], &[]);
    let exists = rep.checks.iter().find(|c| c.kind == "exists").unwrap();
    assert!(!exists.passed);
    assert!(exists.detail.contains("add #N"), "{}", exists.detail);
    // Several matches are still "present" for --not-exists.
    let not_exists = rep.checks.iter().find(|c| c.kind == "not_exists").unwrap();
    assert!(!not_exists.passed, "{}", not_exists.detail);
    spec.first = true;
    let rep = crate::assert::evaluate_sim_assertions("SIM-1", &spec, Some(&snap), &[], &[]);
    let exists = rep.checks.iter().find(|c| c.kind == "exists").unwrap();
    assert!(exists.passed, "{}", exists.detail);
    assert!(
        exists.detail.contains("main.continue.a"),
        "{}",
        exists.detail
    );
}

#[test]
fn daemon_errors_keep_their_code() {
    let err = SimError::err("ambiguous_selector", "selector 'x' matches 2 elements");
    let resp = crate::daemon::DaemonResponse::from_error(&err);
    let wire = serde_json::to_string(&resp).unwrap();
    let back: crate::daemon::DaemonResponse = serde_json::from_str(&wire).unwrap();
    let err = back.into_error("unused");
    assert_eq!(code(&err), Some("ambiguous_selector"));
    assert!(format!("{err:#}").contains("matches 2 elements"));
    let plain = crate::daemon::DaemonResponse::err("boom").into_error("unused");
    assert_eq!(code(&plain), None);
}

#[test]
fn every_sim_error_code_is_listed() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut stack = vec![src];
    let mut found = std::collections::BTreeSet::new();
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|e| e == "rs") && !p.ends_with("selector_tests.rs")
            {
                let text = std::fs::read_to_string(&p).unwrap();
                for piece in text.split("SimError::err(").skip(1) {
                    if let Some(rest) = piece.trim_start().strip_prefix('"') {
                        found.insert(rest.split('"').next().unwrap().to_string());
                    }
                }
            }
        }
    }
    for c in &found {
        assert!(
            crate::error::CODES.contains(&c.as_str()),
            "{c} missing from CODES"
        );
    }
    assert!(found.contains("occluded") && found.contains("ambiguous_selector"));
}
