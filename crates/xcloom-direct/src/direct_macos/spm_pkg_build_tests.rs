use super::*;

#[test]
fn standalone_spm_tuning_preserves_hot_ready_from_extra_build_settings_in_debug() {
    let mut settings = BTreeMap::new();
    settings.insert(
        "OTHER_SWIFT_FLAGS".to_string(),
        "$(inherited) -Xfrontend -enable-implicit-dynamic".to_string(),
    );
    let debug_tuning = resolve_standalone_spm_tuning(&settings, true, "arm64", false);
    assert!(
        debug_tuning.hot_ready,
        "Debug build must preserve hot_ready=true parsed from OTHER_SWIFT_FLAGS even when opts.hot_ready=false"
    );

    let release_tuning = resolve_standalone_spm_tuning(&settings, false, "arm64", true);
    assert!(
        !release_tuning.hot_ready,
        "Release build must keep hot_ready=false"
    );

    let opt_only_tuning = resolve_standalone_spm_tuning(&BTreeMap::new(), true, "arm64", true);
    assert!(
        opt_only_tuning.hot_ready,
        "Explicit opts.hot_ready=true must enable hot_ready in Debug"
    );
}
