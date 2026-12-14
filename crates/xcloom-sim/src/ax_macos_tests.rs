use super::*;

#[cfg(feature = "oracle-tests")]
#[test]
fn native_sim_ax_loads_and_reports_clean_error_for_nonexistent_udid() {
    assert!(
        is_native_sim_ax_available(),
        "expected CoreSimulator + AccessibilityPlatformTranslation to be loadable on macOS"
    );
    let err = describe_ui_json("00000000-0000-0000-0000-000000000000", None, 1000)
        .expect_err("nonexistent UDID must return clean error");
    let msg = format!("{err:#}");
    assert!(
        msg.contains("not found") || msg.contains("not Booted"),
        "unexpected error for nonexistent UDID: {msg}"
    );
}

#[test]
fn named_displays_map_to_ax_display_indexes_without_a_lookup() {
    let udid = "00000000-0000-0000-0000-000000000000";
    let idx = |t| crate::display::ax_display_index_for_udid(udid, t).unwrap();
    assert_eq!(idx(None), 0);
    assert_eq!(idx(Some(SimDisplayTarget::Primary)), 0);
    assert_eq!(idx(Some(SimDisplayTarget::Primary1)), 1);
}
