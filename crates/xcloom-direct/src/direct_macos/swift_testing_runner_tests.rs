use super::*;

#[test]
fn formats_swift_testing_filters_safely_for_module_suite_and_bare_ids() {
    assert_eq!(
        format_swift_testing_filter_regex("DemoTests/MathSuite/addsCorrectly()"),
        r"(?:^|[./])(?:DemoTests[./]MathSuite[./]addsCorrectly(?:\(\))?)(?:[./]|$)"
    );
    assert_eq!(
        format_swift_testing_filter_regex("DemoTests/topLevelCheck()"),
        r"(?:^|[./])(?:DemoTests[./]topLevelCheck(?:\(\))?)(?:[./]|$)"
    );
    assert_eq!(
        format_swift_testing_filter_regex("MathSuite/addsCorrectly"),
        r"(?:^|[./])(?:MathSuite[./]addsCorrectly(?:\([^()]*\))?)(?:[./]|$)"
    );
    assert_eq!(
        format_swift_testing_filter_regex("DemoTests.MathSuite/adds(a:b:)"),
        r"(?:^|[./])(?:DemoTests\.MathSuite[./]adds\(a:b:\))(?:[./]|$)"
    );
}

#[test]
fn swift_testing_runner_cache_key_changes_with_platform_and_toolchain() {
    let k1 = swift_testing_runner_cache_key(
        ApplePlatform::MacOs,
        "arm64-apple-macos14.0",
        "6.4",
        "25G83",
    );
    let k2 = swift_testing_runner_cache_key(
        ApplePlatform::IosSimulator,
        "arm64-apple-ios17.0-simulator",
        "6.4",
        "25G83",
    );
    let k3 = swift_testing_runner_cache_key(
        ApplePlatform::MacOs,
        "arm64-apple-macos14.0",
        "6.5",
        "25G83",
    );
    assert_eq!(k1.len(), 16);
    assert_ne!(k1, k2);
    assert_ne!(k1, k3);

    let i1 = swift_testing_inject_cache_key(
        ApplePlatform::IosSimulator,
        "arm64-apple-ios17.0-simulator",
        "6.4",
        "25G83",
    );
    let i2 = swift_testing_inject_cache_key(
        ApplePlatform::MacOs,
        "arm64-apple-macos14.0",
        "6.4",
        "25G83",
    );
    assert_eq!(i1.len(), 16);
    assert_ne!(i1, i2);
    assert_ne!(i1, k2);
}

#[test]
fn inject_source_guards_fallback_timer_with_cancellable_work_item_and_app_check() {
    assert!(SWIFT_TESTING_INJECT_SWIFT_SOURCE.contains("DispatchWorkItem"));
    assert!(SWIFT_TESTING_INJECT_SWIFT_SOURCE.contains("work?.cancel()"));
    assert!(SWIFT_TESTING_INJECT_SWIFT_SOURCE
        .contains("NotificationCenter.default.removeObserver(obs)"));
    assert!(
        SWIFT_TESTING_INJECT_SWIFT_SOURCE.contains(r#"NSClassFromString("UIApplication") != nil"#)
    );
    assert!(
        SWIFT_TESTING_INJECT_SWIFT_SOURCE.contains(r#"NSClassFromString("NSApplication") != nil"#)
    );
    assert!(SWIFT_TESTING_INJECT_SWIFT_SOURCE.contains("XCLOOM_ST_LAUNCH_FALLBACK_MS"));
    assert!(
        !SWIFT_TESTING_INJECT_SWIFT_SOURCE.contains(".milliseconds(350)) {"),
        "must not schedule an unguarded 350ms fallback timer on UIKit apps"
    );
    assert!(
        !SWIFT_TESTING_INJECT_SWIFT_SOURCE.contains("DispatchQueue.main.async {"),
        "must not race NSApplicationDidFinishLaunchingNotification with an immediate async block"
    );
}
