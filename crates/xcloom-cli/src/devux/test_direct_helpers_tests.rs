use super::*;

#[test]
fn direct_test_extra_settings_and_script_env_honor_vcfg_and_gate_untrusted_pr() {
    let td = tempfile::tempdir().unwrap();
    let mut cfg = XCLoomRepoConfig::default();
    cfg.build_settings
        .insert("MY_TEST_FLAG".into(), "ENABLED".into());
    cfg.build_only_settings
        .insert("BUILD_ONLY_FLAG".into(), "1".into());
    cfg.build_env
        .insert("CUSTOM_TOOL_ROOT".into(), "/opt/tools".into());

    let trusted_settings = resolve_direct_test_extra_settings(Some(&cfg), false);
    assert_eq!(
        trusted_settings.get("MY_TEST_FLAG").map(String::as_str),
        Some("ENABLED")
    );
    assert_eq!(
        trusted_settings.get("BUILD_ONLY_FLAG").map(String::as_str),
        Some("1")
    );
    assert!(resolve_direct_test_extra_settings(Some(&cfg), true).is_empty());

    let (trusted_env, _) = resolve_direct_test_script_env(td.path(), Some(&cfg), false);
    assert_eq!(
        trusted_env.get("CUSTOM_TOOL_ROOT").map(String::as_str),
        Some("/opt/tools")
    );
    let (untrusted_env, _) = resolve_direct_test_script_env(td.path(), Some(&cfg), true);
    assert!(untrusted_env.is_empty());
}

#[test]
fn merge_test_prefetch_scope_keys_includes_per_pin_spm_and_project_scopes() {
    let sample_pin = xcloom_cas::ResolvedSpmPin {
        identity: "swift-nio".into(),
        location: "github.com/apple/swift-nio".into(),
        revision: "deadbeef".into(),
        version: Some("2.0.0".into()),
        branch: None,
    };
    let proj = DirectCasScopePlan {
        project_scope_key: "project:abc".into(),
        package_resolved_scope_key: Some("package-resolved:pr1".into()),
        spm_pin_scopes: vec![xcloom_cas::SpmPinScope {
            pin: sample_pin.clone(),
            scope_key: "spm-pin:nio1".into(),
        }],
    };
    let test = DirectCasScopePlan {
        project_scope_key: "test:abc".into(),
        package_resolved_scope_key: Some("package-resolved:pr1".into()),
        spm_pin_scopes: vec![xcloom_cas::SpmPinScope {
            pin: sample_pin,
            scope_key: "spm-pin:nio1".into(),
        }],
    };
    let keys = merge_test_prefetch_scope_keys(&proj, &test);
    assert!(keys.contains(&"spm-pin:nio1".to_string()));
    assert!(keys.contains(&"package-resolved:pr1".to_string()));
    assert!(keys.contains(&"test:abc".to_string()));
    assert!(keys.contains(&"project:abc".to_string()));
    // No duplicates
    let uniq: std::collections::BTreeSet<&String> = keys.iter().collect();
    assert_eq!(uniq.len(), keys.len());
}

#[test]
fn detect_local_test_project_layout_honors_vcfg_and_project_yml() {
    let td = tempfile::tempdir().unwrap();
    fs::write(
        td.path().join("Package.swift"),
        "// swift-tools-version: 6.0\n",
    )
    .unwrap();
    let args = crate::devux::TestArgs::default();
    let spm_only = detect_local_test_project_layout(td.path(), None, &args).unwrap();
    assert_eq!(spm_only.platform, ApplePlatform::MacOs);
    assert!(spm_only.standalone_spm);
    assert_eq!(spm_only.package_rel.as_deref(), Some("Package.swift"));

    let cfg = XCLoomRepoConfig {
        workspace: "App/Demo.xcworkspace".into(),
        ..Default::default()
    };
    let with_cfg = detect_local_test_project_layout(td.path(), Some(&cfg), &args).unwrap();
    assert_eq!(with_cfg.platform, ApplePlatform::IosSimulator);
    assert!(!with_cfg.standalone_spm);
    assert!(with_cfg.explicit_xcode);
    assert_eq!(
        with_cfg.project_rel.as_deref(),
        Some("App/Demo.xcworkspace")
    );
}
