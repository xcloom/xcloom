use super::*;
use proptest::prelude::*;

fn fast_proptest_config() -> ProptestConfig {
    ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

#[test]
fn bootstrap_c_contains_constructor_getenv_and_main_queue_dispatch() {
    assert!(XCLOOM_HOT_AGENT_BOOTSTRAP_C.contains("__attribute__((constructor))"));
    assert!(XCLOOM_HOT_AGENT_BOOTSTRAP_C.contains("getenv(\"XCLOOM_HOT_PORT\")"));
    assert!(XCLOOM_HOT_AGENT_BOOTSTRAP_C.contains("8790"));
    assert!(XCLOOM_HOT_AGENT_BOOTSTRAP_C.contains("dispatch_async(dispatch_get_main_queue()"));
    assert!(XCLOOM_HOT_AGENT_BOOTSTRAP_C.contains("xcloom_hot_agent_start_on_port"));
}

#[test]
fn injection_env_distinguishes_simulator_vs_native_dyld_insert() {
    let dylib =
        Path::new("/Users/dev/.cache/xcloom/agent/libXCLoomHotAgent-macos-arm64-abc123.dylib");

    let sim_env = hot_agent_injection_env(dylib, 9123, true);
    assert!(sim_env.iter().any(|(k, v)| {
        k == "SIMCTL_CHILD_DYLD_INSERT_LIBRARIES" && v == &dylib.to_string_lossy()
    }));
    assert!(sim_env
        .iter()
        .any(|(k, v)| k == "SIMCTL_CHILD_XCLOOM_HOT_PORT" && v == "9123"));
    assert!(!sim_env.iter().any(|(k, _)| k == "DYLD_INSERT_LIBRARIES"));

    let mac_env = hot_agent_injection_env(dylib, 0, false);
    assert!(mac_env
        .iter()
        .any(|(k, v)| k == "DYLD_INSERT_LIBRARIES" && v == &dylib.to_string_lossy()));
    assert!(mac_env
        .iter()
        .any(|(k, v)| k == "XCLOOM_HOT_PORT" && v == "8790"));
}

#[test]
fn cache_filename_is_deterministic_and_rejects_traversal_arch() {
    let sdk = Path::new("/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk");
    let f1 = hot_agent_dylib_filename(ApplePlatform::MacOs, "arm64", Some(sdk)).unwrap();
    let f2 = hot_agent_dylib_filename(ApplePlatform::MacOs, "ARM64", Some(sdk)).unwrap();
    assert_eq!(f1, f2);
    assert!(f1.starts_with("libXCLoomHotAgent-macos-arm64-"));
    assert!(f1.ends_with(".dylib"));

    let f_sim = hot_agent_dylib_filename(ApplePlatform::IosSimulator, "arm64", Some(sdk)).unwrap();
    assert_ne!(f1, f_sim);
    assert!(f_sim.starts_with("libXCLoomHotAgent-ios-simulator-arm64-"));

    for bad_arch in ["", "../arm64", "arm64/evil", "arm64;rm", "x86-64"] {
        assert!(
            normalize_agent_arch(bad_arch).is_err(),
            "expected '{bad_arch}' to be rejected"
        );
    }
}

#[test]
fn target_triples_cover_all_apple_platforms() {
    assert_eq!(
        agent_target_triple(ApplePlatform::MacOs, "arm64", "15.0"),
        "arm64-apple-macosx15.0"
    );
    assert_eq!(
        agent_target_triple(ApplePlatform::IosSimulator, "arm64", "18.2"),
        "arm64-apple-ios18.2-simulator"
    );
    assert_eq!(
        agent_target_triple(ApplePlatform::Ios, "arm64", "18.0"),
        "arm64-apple-ios18.0"
    );
    assert_eq!(
        agent_target_triple(ApplePlatform::VisionOs, "arm64", ""),
        "arm64-apple-xros1.0"
    );
    assert_eq!(
        agent_target_triple(ApplePlatform::WatchOs, "arm64_32", "10.0"),
        "arm64_32-apple-watchos10.0"
    );
    assert_eq!(
        agent_target_triple(ApplePlatform::TvOs, "arm64", "17.0"),
        "arm64-apple-tvos17.0"
    );
}

#[test]
fn default_cache_dir_ends_with_dot_cache_xcloom_agent() {
    let dir = default_hot_agent_cache_dir();
    assert!(dir.ends_with(".cache/xcloom/agent"), "dir={dir:?}");
}

#[test]
fn hot_agent_dylib_filename_changes_when_sdk_path_changes() {
    let a = hot_agent_dylib_filename(
        ApplePlatform::IosSimulator,
        "arm64",
        Some(Path::new("/SDKs/iPhoneSimulator18.0.sdk")),
    )
    .unwrap();
    let b = hot_agent_dylib_filename(
        ApplePlatform::IosSimulator,
        "arm64",
        Some(Path::new("/SDKs/iPhoneSimulator18.2.sdk")),
    )
    .unwrap();
    assert_ne!(a, b);
}

#[test]
fn hot_agent_dylib_filename_normalizes_mixed_case_and_whitespace_arch() {
    let a = hot_agent_dylib_filename(ApplePlatform::MacOs, "  Arm64e ", None).unwrap();
    let b = hot_agent_dylib_filename(ApplePlatform::MacOs, "arm64e", None).unwrap();
    assert_eq!(a, b);
    assert!(a.contains("-arm64e-"));
}

#[test]
fn normalize_agent_arch_accepts_all_apple_cpu_slices() {
    for valid in ["arm64", "arm64e", "x86_64", "arm64_32"] {
        assert_eq!(normalize_agent_arch(valid).unwrap(), valid);
    }
}

#[test]
fn normalize_agent_arch_rejects_overlong_and_shell_metacharacters() {
    let overlong = "a".repeat(25);
    for bad in [overlong.as_str(), "arm64$1", "arm64`id`", "arm64\0", " "] {
        assert!(normalize_agent_arch(bad).is_err());
    }
}

#[test]
fn hot_agent_injection_env_defaults_port_zero_to_8790_for_both_modes() {
    let p = Path::new("/tmp/libXCLoomHotAgent.dylib");
    let sim = hot_agent_injection_env(p, 0, true);
    let mac = hot_agent_injection_env(p, 0, false);
    assert!(sim
        .iter()
        .any(|(k, v)| k == "SIMCTL_CHILD_XCLOOM_HOT_PORT" && v == "8790"));
    assert!(mac
        .iter()
        .any(|(k, v)| k == "XCLOOM_HOT_PORT" && v == "8790"));
}

#[cfg(feature = "oracle-tests")]
#[test]
fn ensure_hot_agent_dylib_in_dir_fails_cleanly_when_explicit_sdk_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let missing_sdk = tmp.path().join("NonExistentSDK.sdk");
    let err = ensure_hot_agent_dylib_in_dir(
        tmp.path(),
        ApplePlatform::MacOs,
        "arm64",
        Some(&missing_sdk),
    )
    .unwrap_err();
    assert!(!err.to_string().is_empty());
}

#[test]
fn bootstrap_c_honors_xcloom_hot_disable_and_node_port_fallback() {
    assert!(XCLOOM_HOT_AGENT_BOOTSTRAP_C.contains("XCLOOM_HOT_DISABLE"));
    assert!(XCLOOM_HOT_AGENT_BOOTSTRAP_C.contains("XCLOOM_NODE_PORT"));
}

#[test]
fn bootstrap_c_includes_verified_swiftui_attribute_graph_redraw_without_increment_phase() {
    for sym in [
        "AGGraphInvalidateAllValues",
        "$s7SwiftUI20DebugReplaceableViewV20invalidateEverythingyyFZ",
        "$s7SwiftUI14_UIHostingViewC9viewGraphAA0dF0Cvg",
        "$s7SwiftUI13NSHostingViewC9viewGraphAA0dF0Cvg",
        "$s7SwiftUI9GraphHostC5graphSo10AGGraphRefavg",
        "$s7SwiftUI9GraphHostC16emptyTransactionys6UInt32VAA0F0VFfA_",
        "$s7SwiftUI9GraphHostC16emptyTransactionys6UInt32VAA0F0VF",
        "$s7SwiftUI9GraphHostC17flushTransactionsyyF",
        "xcloom_swiftui_enable_accessibility",
        "$s7SwiftUI14_UIHostingViewC20accessibilityEnabledSbvgTj",
        "$s7SwiftUI14_UIHostingViewC20accessibilityEnabledSbvsTj",
        "$s7SwiftUI14_UIHostingViewC30updateAccessibilityEnvironmentyyF",
        "xcloom_swiftui_invalidate_hosting_view",
        "xcloom_swiftui_invalidate_replaceable_views",
        "__attribute__((swiftcall))",
        "__attribute__((swift_context))",
    ] {
        assert!(
            XCLOOM_HOT_AGENT_BOOTSTRAP_C.contains(sym),
            "XCLOOM_HOT_AGENT_BOOTSTRAP_C missing `{sym}`"
        );
    }
    assert!(
        !XCLOOM_HOT_AGENT_BOOTSTRAP_C.contains("$s7SwiftUI9GraphHostC14incrementPhaseyyF"),
        "must NOT invoke GraphHost.incrementPhase() so @State storage stays intact"
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn simulator_hot_agent_dylib_compiles_cleanly_with_swiftui_redraw_bridge() {
    let sdk_out = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
        .output();
    let Ok(sdk_out) = sdk_out else { return };
    if !sdk_out.status.success() {
        return;
    }
    let sdk = PathBuf::from(String::from_utf8_lossy(&sdk_out.stdout).trim());
    if !sdk.is_dir() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let dylib =
        ensure_hot_agent_dylib_in_dir(tmp.path(), ApplePlatform::IosSimulator, "arm64", Some(&sdk))
            .expect("compile real iphonesimulator libXCLoomHotAgent.dylib");
    assert!(dylib.is_file());
    let nm = Command::new("/usr/bin/nm")
        .args(["-gU"])
        .arg(&dylib)
        .output()
        .expect("nm libXCLoomHotAgent.dylib");
    assert!(nm.status.success());
    let syms = String::from_utf8_lossy(&nm.stdout);
    for required in [
        "xcloom_hot_agent_start_on_port",
        "xcloom_swiftui_enable_accessibility",
        "xcloom_swiftui_invalidate_hosting_view",
        "xcloom_swiftui_invalidate_replaceable_views",
        "xcloom_swiftui_invalidate_view_graph",
    ] {
        assert!(
            syms.contains(required),
            "compiled simulator libXCLoomHotAgent.dylib missing `{required}`"
        );
    }
}

proptest! {
    #![proptest_config(fast_proptest_config())]

    #[test]
    fn prop_injection_env_port_and_mode_invariants(
        port in 0u16..=65535u16,
        is_sim in any::<bool>(),
        arch in "[a-zA-Z0-9_]{1,16}",
    ) {
        let clean = normalize_agent_arch(&arch).unwrap();
        prop_assert!(!clean.contains('/'));
        let fname = hot_agent_dylib_filename(ApplePlatform::IosSimulator, &clean, None).unwrap();
        prop_assert!(fname.ends_with(".dylib"));

        let p = PathBuf::from("/tmp").join(&fname);
        let env = hot_agent_injection_env(&p, port, is_sim);
        let want_port = if port == 0 { 8790 } else { port }.to_string();
        if is_sim {
            prop_assert_eq!(&env[0].0, "SIMCTL_CHILD_DYLD_INSERT_LIBRARIES");
            prop_assert_eq!(&env[1].1, &want_port);
        } else {
            prop_assert_eq!(&env[0].0, "DYLD_INSERT_LIBRARIES");
            prop_assert_eq!(&env[1].1, &want_port);
        }
    }
}
