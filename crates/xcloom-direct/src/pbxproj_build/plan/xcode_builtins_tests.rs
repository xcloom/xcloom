use super::*;

#[test]
fn xcode_builtin_table_is_strictly_sorted_and_covers_known_builtins() {
    for pair in XCODE_27_2_BUILTIN_SETTINGS.windows(2) {
        assert!(pair[0] < pair[1], "unsorted or duplicate entry: {pair:?}");
    }
    for builtin in [
        "SWIFT_PLATFORM_TARGET_PREFIX",
        "BUILT_PRODUCTS_DIR",
        "CURRENT_ARCH",
        "arch",
        "DERIVED_FILE_DIR",
        "SDK_NAME",
        "UNLOCALIZED_RESOURCES_FOLDER_PATH",
        "CODE_SIGNING_REQUIRES_TEAM",
        "GENERATED_TEST_ENTRY_POINT_PATH",
        "VERSIONS_FOLDER_PATH",
        "VERSIONS_FOLDER_PATH_SHALLOW_BUNDLE_NO",
        "VERSIONS_FOLDER_PATH_SHALLOW_BUNDLE_YES",
        "_BUILDABLE_SERIALIZATION_KEY",
    ] {
        assert!(is_reserved_xcode_setting(builtin), "{builtin}");
    }
    assert!(!is_reserved_xcode_setting("MAYBE_INPUT_VIDEO_PATH"));
    assert!(!is_reserved_xcode_setting("MY_CUSTOM_FLAG"));
}
