use super::*;

#[test]
fn direct_test_auto_fallback_classifier_distinguishes_unsupported_from_compile_errors() {
    // 1. Typed `DirectUnsupportedError::prefixed` (including wrapped in `.context(...)`)
    //    routes cleanly to auto-fallback with the stripped reason.
    let unsup = anyhow::Error::new(xcloom_direct::DirectUnsupportedError::prefixed(
        "SwiftPM binary target 'SecretSDK' has no .xcframework",
    ))
    .context("building SwiftPM dependencies");
    assert_eq!(
        direct_test_auto_fallback_reason(&unsup).as_deref(),
        Some("SwiftPM binary target 'SecretSDK' has no .xcframework")
    );

    // 2. Real `resolve_xcframework_slice` missing-slice error produced from an on-disk
    //    macOS-only `.xcframework` fixture carries typed `DirectUnsupportedError`.
    let td = tempfile::tempdir().unwrap();
    let xcf = td.path().join("Sparkle.xcframework");
    std::fs::create_dir_all(xcf.join("macos-arm64/Sparkle.framework")).unwrap();
    std::fs::write(
        xcf.join("macos-arm64/Sparkle.framework/Sparkle"),
        b"\xCF\xFA\xED\xFE",
    )
    .unwrap();
    std::fs::write(
            xcf.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>AvailableLibraries</key>
  <array><dict>
    <key>BinaryPath</key><string>Sparkle.framework/Sparkle</string>
    <key>LibraryIdentifier</key><string>macos-arm64</string>
    <key>LibraryPath</key><string>Sparkle.framework</string>
    <key>SupportedArchitectures</key><array><string>arm64</string></array>
    <key>SupportedPlatform</key><string>macos</string>
  </dict></array>
</dict></plist>"#,
        )
        .unwrap();
    let missing_slice =
        xcloom_direct::resolve_xcframework_slice(&xcf, ApplePlatform::IosSimulator, "arm64")
            .expect_err("macOS-only Sparkle.xcframework must fail on ios-simulator")
            .context("resolving target xcframeworks");
    let slice_reason = direct_test_auto_fallback_reason(&missing_slice)
        .expect("real missing xcframework slice error must produce an auto-fallback reason");
    assert!(slice_reason.contains("no compatible slice"));
    assert!(slice_reason.contains("Sparkle.xcframework"));

    // 3. Regular compiler errors MUST NEVER trigger xcodebuild fallback, even if Swift/Clang
    //    diagnostics echo the `XCLOOM-DIRECT-UNSUPPORTED:` or `no compatible slice in '`
    //    substrings (e.g. from user `#error(...)` or string literals).
    let compile_err =
        anyhow::anyhow!("swiftc (AppTests) failed (exit 1): error: cannot find 'foo' in scope");
    assert!(
        direct_test_auto_fallback_reason(&compile_err).is_none(),
        "regular compiler errors must never trigger xcodebuild fallback"
    );
    let spoofed_unsup = anyhow::anyhow!(
            "swiftc (AppTests) failed (exit 1): Tests.swift:4:1: error: XCLOOM-DIRECT-UNSUPPORTED: user #error"
        );
    assert!(
            direct_test_auto_fallback_reason(&spoofed_unsup).is_none(),
            "untyped compile diagnostic containing XCLOOM-DIRECT-UNSUPPORTED text must not trigger fallback"
        );
    let spoofed_slice = anyhow::anyhow!(
            "swiftc (AppTests) failed (exit 1): Tests.swift:9:1: error: no compatible slice in 'Foo.xcframework'"
        );
    assert!(
            direct_test_auto_fallback_reason(&spoofed_slice).is_none(),
            "untyped compile diagnostic containing 'no compatible slice' text must not trigger fallback"
        );

    let wrapped = anyhow::Error::new(DirectTestAutoFallbackError {
        reason: slice_reason,
        source: missing_slice,
    });
    let unwrapped = unwrap_direct_test_fallback_err(wrapped);
    assert!(format!("{unwrapped:#}").contains("no compatible slice"));
}

#[test]
fn structured_test_report_serializes_host_launch_only_when_present() {
    let console = "Test Suite 'DemoTests.xctest' started at direct.\n\
Test Case '-[DemoTests.SmokeTests testOk]' passed (0.001 seconds).\n\
\t Executed 1 test, with 0 failures (0 unexpected) in 0.001 (0.001) seconds\n\
Test Suite 'DemoTests.xctest' passed at direct.\n";
    let mut suite_run = xcloom_direct::DirectSuiteRun {
        all_ok: true,
        console: console.to_string(),
        diagnostics: Vec::new(),
        event_streams: Vec::new(),
        swift_testing_without_stream: false,
        host_launch: None,
    };
    let mut rep = parse_test_output(
        "direct",
        suite_run.all_ok,
        &suite_run.console,
        0.5,
        Vec::new(),
        None,
    );
    test_reporting::apply_direct_results(&mut rep, &suite_run, Default::default());
    let without = serde_json::to_value(&rep).unwrap();
    assert!(
        without.get("host_launch").is_none(),
        "host_launch must be omitted for non-hosted direct runs: {without}"
    );
    assert_eq!(without.get("passed").and_then(|v| v.as_u64()), Some(1));

    suite_run.host_launch = Some("launch".to_string());
    test_reporting::apply_direct_results(&mut rep, &suite_run, Default::default());
    let with = serde_json::to_value(&rep).unwrap();
    assert_eq!(
        with.get("host_launch").and_then(|v| v.as_str()),
        Some("launch"),
        "apply_direct_results must propagate host_launch=\"launch\" for hosted runs: {with}"
    );
}
