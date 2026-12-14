use super::*;

#[test]
fn parses_ax_json_and_resolves_refs_selectors_and_offsets() {
    let sample = r#"[
        {
            "type": "Application",
            "frame": {"x": 0, "y": 0, "width": 402, "height": 874},
            "children": [
                {
                    "type": "Group",
                    "frame": {"x": 0, "y": 0, "width": 402, "height": 874},
                    "children": [
                        {
                            "type": "AXTextField",
                            "AXUniqueId": "auth.email",
                            "AXLabel": "Email",
                            "frame": {"x": 20, "y": 200, "width": 362, "height": 44}
                        },
                        {
                            "type": "StaticText",
                            "AXLabel": "Continue",
                            "frame": {"x": 40, "y": 300, "width": 100, "height": 20}
                        },
                        {
                            "type": "Button",
                            "AXUniqueId": "auth.submit",
                            "AXLabel": "Continue",
                            "frame": {"x": 20, "y": 400, "width": 362, "height": 50}
                        }
                    ]
                }
            ]
        }
    ]"#;
    let snap = parse_ax_json_to_snapshot("TEST-UDID", sample).unwrap();
    // Anonymous Application & Group pruned -> 3 meaningful elements!
    assert_eq!(snap.element_count, 3);
    assert_eq!(snap.elements[0].ref_id, "e1");
    assert_eq!(snap.elements[0].role, "TextField");

    // 1. @e1 ref resolution
    let (pt1, _) = resolve_selector_point("@e1", Some(&snap)).unwrap();
    assert_eq!(pt1, (201.0, 222.0));

    // 2. label:Continue prioritizes interactive Button (y=400..450 -> cy=425) over StaticText!
    let (pt_btn, n_btn) = resolve_selector_point("label:Continue", Some(&snap)).unwrap();
    assert_eq!(n_btn.unwrap().role, "Button");
    assert_eq!(pt_btn, (201.0, 425.0));

    // 3. @dx,dy offset from top-left of element
    let (pt_off, _) = resolve_selector_point("id:auth.email@10,12", Some(&snap)).unwrap();
    assert_eq!(pt_off, (30.0, 212.0));
}

#[test]
fn preserves_tvos_focus_selected_disabled_states_and_wda_rect_envelope() {
    let wda_tvos = r#"{
        "sessionId": "tv-1",
        "value": {
            "type": "XCUIElementTypeApplication",
            "rect": {"x": "0", "y": "0", "width": "1920", "height": "1080"},
            "children": [
                {
                    "type": "XCUIElementTypeButton",
                    "label": "Play",
                    "isEnabled": "1",
                    "isFocused": true,
                    "rect": {"x": 240, "y": 180, "width": 200, "height": 80}
                },
                {
                    "type": "XCUIElementTypeTab",
                    "label": "Library",
                    "isSelected": "1",
                    "isEnabled": true,
                    "rect": {"x": 500, "y": 60, "width": 160, "height": 50}
                },
                {
                    "type": "XCUIElementTypeButton",
                    "label": "Purchase",
                    "isEnabled": "0",
                    "rect": {"x": 240, "y": 300, "width": 200, "height": 80}
                }
            ]
        }
    }"#;
    let snap = parse_ax_json_to_snapshot("TVOS-UDID", wda_tvos).unwrap();
    assert_eq!(snap.viewport_width, 1920.0);
    assert_eq!(snap.viewport_height, 1080.0);
    assert_eq!(snap.element_count, 3);
    assert!(snap.elements[0].focused);
    assert!(snap.elements[1].selected);
    assert!(!snap.elements[2].enabled);

    let rendered = format_compact_tree(&snap);
    assert!(rendered.contains("[e1] Button label=\"Play\" [focused] (240,180 200x80)"));
    assert!(rendered.contains("[e2] Tab label=\"Library\" [selected] (500,60 160x50)"));
    assert!(rendered.contains("[e3] Button label=\"Purchase\" [disabled] (240,300 200x80)"));

    let (pt_focus, focused_el) = resolve_selector_point("[focused]", Some(&snap)).unwrap();
    assert_eq!(focused_el.unwrap().label, "Play");
    assert_eq!(pt_focus, (340.0, 220.0));
}

#[test]
fn maps_tvos_siri_remote_and_keyboard_hid_codes() {
    assert_eq!(resolve_hid_keycode("up").unwrap(), 82);
    assert_eq!(resolve_hid_keycode("down").unwrap(), 81);
    assert_eq!(resolve_hid_keycode("left").unwrap(), 80);
    assert_eq!(resolve_hid_keycode("right").unwrap(), 79);
    assert_eq!(resolve_hid_keycode("select").unwrap(), 40);
    assert_eq!(resolve_hid_keycode("enter").unwrap(), 40);
    assert_eq!(resolve_hid_keycode("menu").unwrap(), 41);
    assert_eq!(resolve_hid_keycode("escape").unwrap(), 41);
    assert_eq!(resolve_hid_keycode("backspace").unwrap(), 42);
    assert_eq!(resolve_hid_keycode("tab").unwrap(), 43);
    assert_eq!(resolve_hid_keycode("a").unwrap(), 4);
    assert_eq!(resolve_hid_keycode("0").unwrap(), 39);
    assert_eq!(resolve_hid_keycode("0x28").unwrap(), 40);
    assert_eq!(resolve_hid_keycode("128").unwrap(), 128);
    assert_eq!(normalize_sim_button("side_button").unwrap(), "side-button");
    assert_eq!(normalize_sim_button("apple_pay").unwrap(), "apple-pay");
}

#[test]
fn hid_keycode_and_button_normalizer_reject_invalid_inputs_and_map_crown_and_alphanum() {
    assert_eq!(normalize_sim_button("digital-crown").unwrap(), "home");
    assert_eq!(normalize_sim_button("power").unwrap(), "lock");
    assert_eq!(normalize_sim_button("wallet").unwrap(), "apple-pay");
    assert!(normalize_sim_button("turbo-boost").is_err());

    assert_eq!(resolve_hid_keycode("z").unwrap(), 29);
    assert_eq!(resolve_hid_keycode("9").unwrap(), 38);
    assert_eq!(resolve_hid_keycode("play-pause").unwrap(), 44);
    assert_eq!(resolve_hid_keycode("page_down").unwrap(), 78);
    assert!(resolve_hid_keycode("").is_err());
    assert!(resolve_hid_keycode("0x1ff").is_err());
    assert!(resolve_hid_keycode("300").is_err());
}

#[test]
fn selector_resolution_supports_nth_index_substring_type_and_coordinate_pairs() {
    let sample = r#"[
        {
            "type": "Application",
            "frame": {"x": 0, "y": 0, "width": 393, "height": 852},
            "children": [
                {"type": "Button", "AXLabel": "Buy Now — $9.99", "frame": {"x": 20, "y": 100, "width": 160, "height": 40}},
                {"type": "Button", "AXLabel": "Buy Now — $19.99", "frame": {"x": 20, "y": 200, "width": 160, "height": 40}},
                {"type": "Switch", "AXUniqueId": "notif.toggle", "AXValue": "1", "frame": {"x": 300, "y": 320, "width": 50, "height": 30}}
            ]
        }
    ]"#;
    let snap = parse_ax_json_to_snapshot("SEL-UDID", sample).unwrap();
    let (p_sub2, el2) = resolve_selector_point("label~:Buy Now#2", Some(&snap)).unwrap();
    assert_eq!(el2.unwrap().label, "Buy Now — $19.99");
    assert_eq!(p_sub2, (100.0, 220.0));

    let (p_sw, sw) = resolve_selector_point("type:Switch", Some(&snap)).unwrap();
    assert_eq!(sw.unwrap().identifier, "notif.toggle");
    assert_eq!(p_sw, (325.0, 335.0));

    assert!(resolve_selector_point("label~:Buy Now#9", Some(&snap)).is_err());
}

#[test]
fn tree_cache_roundtrip_and_invalidation_cleanly_manage_state() {
    let key = format!("unit-cache-{}", std::process::id());
    let snap = parse_ax_json_to_snapshot(
        &key,
        r#"[{"type":"Button","AXLabel":"OK","frame":{"x":10,"y":20,"width":80,"height":40}}]"#,
    )
    .unwrap();
    save_tree_cache(&snap).unwrap();
    let loaded = load_tree_cache(&key).unwrap();
    assert_eq!(loaded.element_count, 1);
    invalidate_tree_cache(&key);
    assert!(load_tree_cache(&key).is_err());
}

#[test]
fn filters_private_uikit_chrome_and_sentinel_rects_by_default_while_preserving_children() {
    let sample = r#"[
        {
            "type": "Application",
            "frame": {"x": 0, "y": 0, "width": 393, "height": 852},
            "children": [
                {
                    "type": "_UIBarBackground",
                    "AXLabel": "Chrome",
                    "frame": {"x": 0, "y": 0, "width": 393, "height": 98},
                    "children": [
                        {"type": "Button", "AXUniqueId": "nav.back", "AXLabel": "Back", "frame": {"x": 8, "y": 48, "width": 60, "height": 44}}
                    ]
                },
                {
                    "type": "StaticText",
                    "AXLabel": "SentinelNode",
                    "frame": {"x": 1.7976931348623157e308, "y": 0, "width": 100, "height": 20}
                }
            ]
        }
    ]"#;
    let filtered = parse_ax_json_to_snapshot("SIM-FILTER", sample).unwrap();
    assert_eq!(filtered.element_count, 1);
    assert_eq!(filtered.elements[0].identifier, "nav.back");

    let with_private = parse_ax_json_to_snapshot_with_options(
        "SIM-FILTER",
        sample,
        UiTreeFilterOptions {
            include_private_views: true,
        },
    )
    .unwrap();
    assert_eq!(with_private.element_count, 2);
    assert_eq!(with_private.elements[0].role, "_UIBarBackground");
    assert_eq!(with_private.elements[1].identifier, "nav.back");
}

#[test]
fn tree_cache_writes_atomically_and_expires_after_ttl() {
    let td = tempfile::tempdir().unwrap();
    let cache_path = td.path().join("sim-refs").join("SIM-TTL.json");
    let snap = parse_ax_json_to_snapshot(
        "SIM-TTL",
        r#"[{"type":"Button","AXLabel":"Pay","frame":{"x":20,"y":40,"width":100,"height":44}}]"#,
    )
    .unwrap();

    let t0 = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    save_tree_cache_at(&cache_path, &snap, t0).unwrap();

    // Atomic write leaves no leftover `.tmp.*` sibling files.
    let dir_entries: Vec<String> = fs::read_dir(cache_path.parent().unwrap())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(dir_entries, vec!["SIM-TTL.json".to_string()]);

    // Fresh within TTL (29s < 30s) returns Some(snapshot).
    let fresh = load_tree_cache_at(
        &cache_path,
        DEFAULT_TREE_CACHE_TTL,
        t0 + Duration::from_secs(29),
    )
    .unwrap();
    assert!(fresh.is_some());
    assert_eq!(fresh.unwrap().elements[0].label, "Pay");

    // Exact boundary (30s == 30s) is still fresh; 31s expires to None so stale refs are never clicked.
    assert!(load_tree_cache_at(
        &cache_path,
        DEFAULT_TREE_CACHE_TTL,
        t0 + Duration::from_secs(30),
    )
    .unwrap()
    .is_some());
    assert!(load_tree_cache_at(
        &cache_path,
        DEFAULT_TREE_CACHE_TTL,
        t0 + Duration::from_secs(31),
    )
    .unwrap()
    .is_none());

    // Second atomic write replaces the file cleanly.
    let snap2 = parse_ax_json_to_snapshot(
        "SIM-TTL",
        r#"[{"type":"Button","AXLabel":"Done","frame":{"x":10,"y":10,"width":80,"height":40}}]"#,
    )
    .unwrap();
    let t1 = t0 + Duration::from_secs(40);
    save_tree_cache_at(&cache_path, &snap2, t1).unwrap();
    let reloaded = load_tree_cache_at(
        &cache_path,
        DEFAULT_TREE_CACHE_TTL,
        t1 + Duration::from_secs(5),
    )
    .unwrap()
    .unwrap();
    assert_eq!(reloaded.elements[0].label, "Done");
}

#[test]
fn selector_resolution_handles_escaped_and_quoted_hash_and_at_labels() {
    let sample = r#"[
        {
            "type": "Application",
            "frame": {"x": 0, "y": 0, "width": 393, "height": 852},
            "children": [
                {"type": "Button", "AXLabel": "Order #12", "frame": {"x": 20, "y": 100, "width": 160, "height": 40}},
                {"type": "Button", "AXLabel": "Order #12", "frame": {"x": 20, "y": 180, "width": 160, "height": 40}},
                {"type": "Button", "AXLabel": "Meet @10,20", "frame": {"x": 40, "y": 260, "width": 180, "height": 40}},
                {"type": "Button", "AXUniqueId": "row#2", "AXLabel": "Item", "frame": {"x": 10, "y": 340, "width": 100, "height": 40}}
            ]
        }
    ]"#;
    let snap = parse_ax_json_to_snapshot("ESC-UDID", sample).unwrap();

    // Quoted exact literal containing `#12`: two buttons carry it, so it needs `#N`.
    let both = resolve_selector_point(r#"label:"Order #12""#, Some(&snap)).unwrap_err();
    assert!(
        format!("{both:#}").contains("matches 2 elements"),
        "{both:#}"
    );
    let (p1, n1) = resolve_selector_point(r##"label:"Order #12"#1"##, Some(&snap)).unwrap();
    assert_eq!(n1.unwrap().label, "Order #12");
    assert_eq!(p1, (100.0, 120.0));

    // Quoted exact literal with external `#2` ordinal and `@10,5` offset
    let (p2, n2) = resolve_selector_point(r##"label:"Order #12"#2@10,5"##, Some(&snap)).unwrap();
    assert_eq!(n2.unwrap().y, 180.0);
    assert_eq!(p2, (30.0, 185.0));

    // Backslash-escaped `\#` in unquoted selector + unescaped `#2` ordinal
    let (p3, n3) = resolve_selector_point(r"label:Order \#12#1", Some(&snap)).unwrap();
    assert_eq!(n3.unwrap().y, 100.0);
    assert_eq!(p3, (100.0, 120.0));
    let (p4, n4) = resolve_selector_point(r"label:Order \#12#2", Some(&snap)).unwrap();
    assert_eq!(n4.unwrap().y, 180.0);
    assert_eq!(p4, (100.0, 200.0));

    // Quoted and escaped `@dx,dy`-like label text (must not be mistaken for offset)
    let (p5, n5) = resolve_selector_point(r#"label:"Meet @10,20""#, Some(&snap)).unwrap();
    assert_eq!(n5.unwrap().label, "Meet @10,20");
    assert_eq!(p5, (130.0, 280.0));

    let (p6, n6) = resolve_selector_point(r"label:Meet \@10,20@4,6", Some(&snap)).unwrap();
    assert_eq!(n6.unwrap().label, "Meet @10,20");
    assert_eq!(p6, (44.0, 266.0));

    // Escaped `#` in accessibility identifier
    let (p7, n7) = resolve_selector_point(r"id:row\#2", Some(&snap)).unwrap();
    assert_eq!(n7.unwrap().identifier, "row#2");
    assert_eq!(p7, (60.0, 360.0));

    // Malformed quoted selectors return explicit syntax errors instead of matching literal `"`
    let unclosed = resolve_selector_point(r#"label:"Order #12"#, Some(&snap))
        .expect_err("unclosed quote must return syntax error");
    assert!(format!("{unclosed:#}").contains("unterminated double quote"));

    let bad_nth = resolve_selector_point(r##"label:"Order #12"#bad"##, Some(&snap))
        .expect_err("malformed #N suffix after quoted selector must error");
    assert!(format!("{bad_nth:#}").contains("malformed ordinal suffix"));

    let bad_off = resolve_selector_point(r#"label:"Order #12"@abc"#, Some(&snap))
        .expect_err("malformed @dx,dy suffix after quoted selector must error");
    assert!(format!("{bad_off:#}").contains("malformed offset suffix"));

    let stray_tail = resolve_selector_point(r#"label:"Order #12"extra"#, Some(&snap))
        .expect_err("stray suffix after closing quote must error");
    assert!(format!("{stray_tail:#}").contains("malformed suffix"));
}

#[test]
fn tree_cache_preserves_elapsed_age_and_isolates_display_keys() {
    let td = tempfile::tempdir().unwrap();
    let cover_key = tree_cache_key_for_display("DUO-1", Some(SimDisplayTarget::Primary));
    let inner_key = tree_cache_key_for_display("DUO-1", Some(SimDisplayTarget::Primary1));
    let unfolded_key = tree_cache_key_for_display("DUO-1", Some(SimDisplayTarget::Primary1));
    assert_eq!(cover_key, "DUO-1");
    assert_eq!(inner_key, unfolded_key);
    assert_ne!(cover_key, inner_key);

    let path = td.path().join(format!("{inner_key}.json"));
    let snap = parse_ax_json_to_snapshot(
        "DUO-1",
        r#"[{"type":"Button","AXLabel":"Inner","frame":{"x":700,"y":200,"width":100,"height":44}}]"#,
    )
    .unwrap();
    let t0 = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    save_tree_cache_at(&path, &snap, t0).unwrap();

    let loaded =
        load_tree_cache_with_age_at(&path, DEFAULT_TREE_CACHE_TTL, t0 + Duration::from_secs(18))
            .unwrap()
            .unwrap();
    assert_eq!(loaded.age, Duration::from_secs(18));
    assert_eq!(
        DEFAULT_TREE_CACHE_TTL.saturating_sub(loaded.age),
        Duration::from_secs(12)
    );
    assert!(is_ref_selector("@e1"));
    assert!(is_ref_selector("e12"));
    assert!(is_ref_selector("@e4@10,20"));
    assert!(!is_ref_selector("label:Order #12"));
    assert!(!is_ref_selector("email"));
}

#[test]
fn discover_axe_binary_never_falls_back_to_hardcoded_homebrew_when_path_is_empty() {
    assert_eq!(discover_axe_binary_from_env(None, Some("")), None);
    assert_eq!(
        discover_axe_binary_from_env(None, Some("/nonexistent/bin:/also-missing")),
        None
    );

    let td = tempfile::tempdir().unwrap();
    let fake_axe = td.path().join("axe");
    std::fs::write(&fake_axe, "#!/bin/sh\n").unwrap();
    assert_eq!(
        discover_axe_binary_from_env(None, Some(&td.path().display().to_string())),
        Some(fake_axe.clone())
    );
    assert_eq!(
        discover_axe_binary_from_env(Some(&fake_axe.display().to_string()), Some("")),
        Some(fake_axe)
    );
}
