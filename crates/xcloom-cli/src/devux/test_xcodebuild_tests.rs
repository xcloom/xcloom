use super::*;

const ONE_FAILED: &str = "Test Case '-[AuthTests testRefresh]' failed (0.042 seconds).\n";

fn loaded_report(
    exit_ok: bool,
    console: &str,
    loaded: Result<xcloom_core::test_results::RunResults>,
    enumerate: Result<Vec<TestId>>,
) -> StructuredTestReport {
    let mut rep = parse_test_output("xcodebuild", exit_ok, console, 1.0, Vec::new(), None);
    apply_loaded_result_bundle(
        &mut rep,
        exit_ok,
        loaded,
        &[],
        || enumerate,
        Default::default(),
    );
    rep
}

#[test]
fn plain_test_tracks_current_scheme_and_plan_while_staged_test_requires_manifest() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let project = root.join("Ledger.xcodeproj");
    let shared = project.join("xcshareddata/xcschemes");
    fs::create_dir_all(&shared).unwrap();
    let scheme = shared.join("Ledger.xcscheme");
    let config =
        || xcloom_direct::xcscheme::container_test_config(&project, "Ledger", root).unwrap();
    let expected = || {
        let targets = enumeration_targets(None, config()).unwrap();
        let tests = [
            "A/Invoice/testCost()",
            "A/Invoice/testTax()",
            "B/Invoice/testTax()",
        ]
        .into_iter()
        .map(TestId::new)
        .collect();
        xcresult::scheme_tests(tests, &targets)
    };
    let xml = r#"<Scheme><TestAction><Testables>
        <TestableReference skipped="NO"><BuildableReference BlueprintName="A"/>
          <SkippedTests><Test Identifier="Invoice/testTax()"/></SkippedTests>
        </TestableReference>
        <TestableReference skipped="NO"><BuildableReference BlueprintName="B"/></TestableReference>
    </Testables></TestAction></Scheme>"#;
    fs::write(&scheme, xml).unwrap();
    assert_eq!(
        expected().unwrap(),
        [
            TestId::new("A/Invoice/testCost()"),
            TestId::new("B/Invoice/testTax()")
        ]
    );
    assert!(enumeration_targets(Some((root.to_owned(), "Ledger")), config()).is_err());
    fs::write(root.join("Ledger_old.xctestrun"), br#"<plist version="1.0"><dict><key>Old</key><dict><key>BlueprintName</key><string>B</string></dict></dict></plist>"#).unwrap();
    let staged = enumeration_targets(Some((root.to_owned(), "Ledger")), config()).unwrap();
    assert_eq!(staged[0].len(), 1);
    assert_eq!(staged[0][0].name, "B");
    fs::write(&scheme, xml.replace("Invoice/testTax()", "Invoice/testTax")).unwrap();
    assert!(expected().unwrap_err().to_string().contains("omits ()"));
    fs::write(
        &scheme,
        xml.replace(r#"<Test Identifier="Invoice/testTax()"/>"#, ""),
    )
    .unwrap();
    assert_eq!(expected().unwrap().len(), 3);

    fs::write(&scheme, r#"<Scheme><TestAction><TestPlans><TestPlanReference reference="container:Ledger.xctestplan" default="YES"/></TestPlans></TestAction></Scheme>"#).unwrap();
    assert!(enumeration_targets(None, config()).is_err());
    fs::write(root.join("Ledger.xctestplan"), r#"{
       "configurations":[{"name":"Default","id":"1","options":{}}],
       "defaultOptions":{}, "version":1,
       "testTargets":[{"target":{"name":"A","identifier":"A1","containerPath":"container:Ledger.xcodeproj"},"selectedTests":["Invoice/testTax()"]}]
    }"#).unwrap();
    assert_eq!(expected().unwrap(), [TestId::new("A/Invoice/testTax()")]);
}

#[test]
fn a_passing_run_without_results_or_expected_list_is_incomplete() {
    let empty = xcloom_core::test_results::RunResults::empty(
        xcloom_core::test_results::ResultSource::Xcresult,
    );
    let rep = loaded_report(
        true,
        "",
        Ok(empty),
        Err(anyhow::anyhow!("enumerate failed")),
    );
    assert!(!rep.ok);
    assert!(rep.completeness.is_incomplete(), "{:?}", rep.completeness);
}

#[test]
fn a_failing_run_with_an_unreadable_bundle_is_incomplete_once_tests_reported() {
    let rep = loaded_report(
        false,
        ONE_FAILED,
        Err(anyhow::anyhow!("bundle unreadable")),
        Ok(Vec::new()),
    );
    assert!(rep.completeness.is_incomplete(), "{:?}", rep.completeness);
    // A build error: no test reported, the console explains the failure.
    let rep = loaded_report(
        false,
        "error: build failed\n",
        Err(anyhow::anyhow!("no bundle")),
        Ok(Vec::new()),
    );
    assert!(!rep.completeness.is_incomplete());
}

fn write_sample_ui_test_xcodeproj(root: &Path, include_test_target_name: bool) -> PathBuf {
    let xp = root.join("Scamp.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    let test_target_line = if include_test_target_name {
        "\t\t\t\tTEST_TARGET_NAME = ScampApp;\n"
    } else {
        ""
    };
    let pbx = format!(
        r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
		100000000000000000000001 /* ScampApp */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 200000000000000000000001;
			buildPhases = ();
			dependencies = ();
			name = ScampApp;
			productName = Scamp;
			productType = "com.apple.product-type.application";
		}};
		100000000000000000000002 /* ScampTests */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 200000000000000000000002;
			buildPhases = ();
			dependencies = ();
			name = ScampTests;
			productName = ScampTests;
			productType = "com.apple.product-type.bundle.unit-test";
		}};
		100000000000000000000003 /* ScampIntentTests */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 200000000000000000000003;
			buildPhases = ();
			dependencies = (400000000000000000000001);
			name = ScampIntentTests;
			productName = ScampIntentTests;
			productType = "com.apple.product-type.bundle.ui-testing";
		}};
		400000000000000000000001 = {{
			isa = PBXTargetDependency;
			target = 100000000000000000000001;
		}};
		200000000000000000000001 = {{
			isa = XCConfigurationList;
			buildConfigurations = (300000000000000000000001);
			defaultConfigurationName = Debug;
		}};
		200000000000000000000002 = {{
			isa = XCConfigurationList;
			buildConfigurations = (300000000000000000000002);
			defaultConfigurationName = Debug;
		}};
		200000000000000000000003 = {{
			isa = XCConfigurationList;
			buildConfigurations = (300000000000000000000003);
			defaultConfigurationName = Debug;
		}};
		300000000000000000000001 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_BUNDLE_IDENTIFIER = app.scamp.ios;
				PRODUCT_NAME = Scamp;
				SDKROOT = iphoneos;
			}};
			name = Debug;
		}};
		300000000000000000000002 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_BUNDLE_IDENTIFIER = app.scamp.ios.tests;
				PRODUCT_NAME = ScampTests;
				SDKROOT = iphoneos;
			}};
			name = Debug;
		}};
		300000000000000000000003 = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_BUNDLE_IDENTIFIER = app.scamp.ios.intenttests;
				PRODUCT_NAME = ScampIntentTests;
				SDKROOT = iphoneos;
{test_target_line}			}};
			name = Debug;
		}};
		900000000000000000000001 = {{
			isa = PBXProject;
			buildConfigurationList = 200000000000000000000001;
			targets = (
				100000000000000000000001,
				100000000000000000000002,
				100000000000000000000003,
			);
		}};
	}};
	rootObject = 900000000000000000000001;
}}
"#
    );
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();
    xp
}

#[test]
fn extracts_ui_test_host_app_product_name_and_bundle_id_from_pbxproj() {
    let td = tempfile::tempdir().unwrap();
    let _xp = write_sample_ui_test_xcodeproj(td.path(), true);
    let container = vec!["-project".to_string(), "Scamp.xcodeproj".to_string()];

    // Selecting the UI-testing target extracts `Scamp` (PRODUCT_NAME of `ScampApp`).
    let specs = resolve_selected_ui_test_host_apps(
        td.path(),
        &container,
        "ScampApp",
        ApplePlatform::IosSimulator,
        &["ScampIntentTests".to_string()],
        None,
        false,
    );
    assert_eq!(
        specs,
        vec![UiTestHostAppSpec {
            ui_test_target: "ScampIntentTests".to_string(),
            host_target_name: "ScampApp".to_string(),
            host_product_name: "Scamp".to_string(),
            bundle_id_hint: Some("app.scamp.ios".to_string()),
        }]
    );

    // Selecting ONLY the unit-test target does NOT activate the UI-test host pre-install path.
    let unit_only = resolve_selected_ui_test_host_apps(
        td.path(),
        &container,
        "ScampApp",
        ApplePlatform::IosSimulator,
        &["ScampTests".to_string()],
        None,
        false,
    );
    assert!(unit_only.is_empty());

    // Selection still records the `bundle.ui-testing` target even when `TEST_TARGET_NAME` is absent,
    // and auto-stock triggers on either selected UI-test targets or a `bundle.ui-testing` fallback reason.
    let note_selected =
        should_auto_stock_simulator_for_ui_tests(false, &["ScampIntentTests".to_string()], None);
    assert!(note_selected
        .as_deref()
        .is_some_and(|n| n.contains("ScampIntentTests") && n.contains("stock mode")));
    assert!(should_auto_stock_simulator_for_ui_tests(
        true,
        &["ScampIntentTests".to_string()],
        Some("bundle.ui-testing target unsupported"),
    )
    .is_none());
    let note_fallback = should_auto_stock_simulator_for_ui_tests(
        false,
        &[],
        Some("target ScampIntentTests has product type com.apple.product-type.bundle.ui-testing"),
    );
    assert!(note_fallback
        .as_deref()
        .is_some_and(|n| n.contains("bundle.ui-testing") && n.contains("stock mode")));
    assert!(should_auto_stock_simulator_for_ui_tests(false, &[], None).is_none());

    // macOS platform never activates the iOS Simulator host pre-install path.
    let mac_specs = resolve_selected_ui_test_host_apps(
        td.path(),
        &container,
        "ScampApp",
        ApplePlatform::MacOs,
        &["ScampIntentTests".to_string()],
        None,
        false,
    );
    assert!(mac_specs.is_empty());
}

#[test]
fn skips_ui_test_host_install_when_test_target_name_is_absent() {
    let td = tempfile::tempdir().unwrap();
    let _xp = write_sample_ui_test_xcodeproj(td.path(), false);
    let container = vec!["-project".to_string(), "Scamp.xcodeproj".to_string()];

    let specs = resolve_selected_ui_test_host_apps(
        td.path(),
        &container,
        "ScampApp",
        ApplePlatform::IosSimulator,
        &["ScampIntentTests".to_string()],
        None,
        false,
    );
    assert!(specs.is_empty());
}

#[test]
fn locates_built_simulator_host_app_via_xctestrun_and_confined_fallback() {
    let td = tempfile::tempdir().unwrap();
    let dd = td.path().join("dd");
    let products = dd.join("Build/Products");
    let staging_app = products.join("Staging-iphonesimulator/Scamp.app");
    fs::create_dir_all(&staging_app).unwrap();
    let canon_staging = fs::canonicalize(&staging_app).unwrap();
    assert_eq!(
        locate_built_simulator_host_app(&dd, "Scamp"),
        Some(canon_staging.clone())
    );

    // Traversal names are rejected before filesystem lookup.
    assert_eq!(locate_built_simulator_host_app(&dd, "../Scamp"), None);

    // FormatVersion 1 `.xctestrun` with `__TESTROOT__` wins over fallback scanning.
    let custom_app = products.join("Custom-iphonesimulator/Scamp.app");
    fs::create_dir_all(&custom_app).unwrap();
    let canon_custom = fs::canonicalize(&custom_app).unwrap();
    fs::write(
            products.join("Scamp_iphonesimulator-arm64.xctestrun"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>ScampIntentTests</key>
  <dict>
    <key>UITargetAppPath</key>
    <string>__TESTROOT__/Custom-iphonesimulator/Scamp.app</string>
  </dict>
</dict></plist>
"#,
        )
        .unwrap();
    let spec = UiTestHostAppSpec {
        ui_test_target: "ScampIntentTests".to_string(),
        host_target_name: "ScampApp".to_string(),
        host_product_name: "Scamp".to_string(),
        bundle_id_hint: Some("app.scamp.ios".to_string()),
    };
    assert_eq!(
        resolve_built_ui_test_host_app(&dd, &spec),
        Some(canon_custom)
    );

    // `.xctestrun` pointing outside `Build/Products` is rejected (confine check),
    // falling back to the confined simulator product.
    let outside_app = td.path().join("Outside.app");
    fs::create_dir_all(&outside_app).unwrap();
    fs::write(
            products.join("Scamp_iphonesimulator-arm64.xctestrun"),
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>TestConfigurations</key>
  <array><dict>
    <key>TestTargets</key>
    <array><dict>
      <key>BlueprintName</key><string>ScampIntentTests</string>
      <key>UITargetAppPath</key><string>{}</string>
    </dict></array>
  </dict></dict></array>
</dict></plist>
"#,
                outside_app.display()
            ),
        )
        .unwrap();
    assert_eq!(locate_host_app_from_xctestrun(&dd, &spec), None);
    assert!(resolve_built_ui_test_host_app(&dd, &spec)
        .unwrap()
        .starts_with(fs::canonicalize(&products).unwrap()));
}

#[test]
fn untrusted_test_env_scrubs_secrets_and_spm_policy_refuses_host_eval() {
    let env = build_untrusted_test_env_from(
        vec![
            ("HOME".into(), "/Users/tester".into()),
            ("ASC_PRIVATE_KEY".into(), "secret-asc".into()),
            ("GH_TOKEN".into(), "dummy-gh-token-for-scrub-test".into()),
            ("XCLOOM_TOKEN".into(), "xcl_secret".into()),
            ("SWIFTPM_ENABLE_PLUGINS".into(), "1".into()),
            ("AWS_SECRET_ACCESS_KEY".into(), "aws".into()),
        ],
        Some(Path::new("/Applications/Xcode.app/Contents/Developer")),
    );
    assert_eq!(env.get("HOME").map(String::as_str), Some("/Users/tester"));
    assert_eq!(
        env.get("DEVELOPER_DIR").map(String::as_str),
        Some("/Applications/Xcode.app/Contents/Developer")
    );
    assert!(env.contains_key("PATH"));
    assert!(!env.contains_key("ASC_PRIVATE_KEY"));
    assert!(!env.contains_key("GH_TOKEN"));
    assert!(!env.contains_key("XCLOOM_TOKEN"));
    assert!(!env.contains_key("SWIFTPM_ENABLE_PLUGINS"));
    assert!(!env.contains_key("AWS_SECRET_ACCESS_KEY"));

    let td = tempfile::tempdir().unwrap();
    fs::write(
            td.path().join("Package.swift"),
            "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"Demo\")\n",
        )
        .unwrap();
    let err = enforce_untrusted_swiftpm_test_policy(td.path(), None, false).unwrap_err();
    assert!(
        format!("{err:#}").contains("--untrusted-pr"),
        "unexpected error: {err:#}"
    );

    let audit = build_xcodebuild_test_audit_args(
        &["-project".into(), "Demo.xcodeproj".into()],
        "Demo",
        Path::new("/tmp/untrusted-dd"),
        Some("generic/platform=iOS Simulator"),
        &["CODE_SIGNING_ALLOWED=NO"],
    );
    assert_eq!(audit[0], "test");
    assert!(audit
        .windows(2)
        .any(|w| w == ["-derivedDataPath", "/tmp/untrusted-dd"]));
    assert!(audit
        .windows(2)
        .any(|w| w == ["-destination", "generic/platform=iOS Simulator"]));
    assert!(audit.contains(&"-disableAutomaticPackageResolution".to_string()));
    assert!(audit.contains(&"-onlyUsePackageVersionsFromResolvedFile".to_string()));
    assert!(audit.contains(&"-skipPackageUpdates".to_string()));
    assert!(audit.contains(&"ENABLE_USER_SCRIPT_SANDBOXING=YES".to_string()));
    assert!(!audit.contains(&"-skipPackagePluginValidation".to_string()));
    assert!(!audit.contains(&"-skipMacroValidation".to_string()));
}

#[test]
fn host_app_preinstall_always_installs_fresh_build_and_errors_when_missing() {
    let td = tempfile::tempdir().unwrap();
    let dd = td.path().join("dd");
    let app_dir = dd.join("Build/Products/Debug-iphonesimulator/Scamp.app");
    fs::create_dir_all(&app_dir).unwrap();
    let canon_app = fs::canonicalize(&app_dir).unwrap();

    let specs = vec![UiTestHostAppSpec {
        ui_test_target: "ScampIntentTests".to_string(),
        host_target_name: "ScampApp".to_string(),
        host_product_name: "Scamp".to_string(),
        bundle_id_hint: None,
    }];

    // Always installs freshly built host app (never skips on reused simulators).
    let mut installed = Vec::new();
    let res =
        ensure_ui_test_host_apps_installed_with("SIM-REUSED", &dd, &specs, true, |udid, path| {
            installed.push((udid.to_string(), path.to_path_buf()));
            Ok(())
        })
        .unwrap();
    assert_eq!(
        installed,
        vec![("SIM-REUSED".to_string(), canon_app.clone())]
    );
    assert_eq!(res, vec![canon_app]);

    // Missing host `.app` fails explicitly instead of silently continuing.
    let empty_dd = td.path().join("empty-dd");
    fs::create_dir_all(empty_dd.join("Build/Products")).unwrap();
    let missing_err = ensure_ui_test_host_apps_installed_with(
        "SIM-CLEAN",
        &empty_dd,
        &specs,
        true,
        |_udid, _path| Ok(()),
    )
    .unwrap_err();
    let msg = format!("{missing_err:#}");
    assert!(
        msg.contains("Scamp.app") && msg.contains("ScampIntentTests"),
        "expected clear missing-host-app error naming target and bundle, got: {msg}"
    );
}

#[test]
fn disabled_ui_bundle_does_not_schedule_a_host_install() {
    let td = tempfile::tempdir().unwrap();
    let xp = write_sample_ui_test_xcodeproj(td.path(), true);
    let dir = xp.join("xcshareddata/xcschemes");
    fs::create_dir_all(&dir).unwrap();
    let scheme = dir.join("ScampApp.xcscheme");
    let project = ["-project".into(), "Scamp.xcodeproj".into()];
    let selected = |filters: &[String]| {
        resolve_selected_ui_test_selection(
            td.path(),
            &project,
            "ScampApp",
            "Debug",
            ApplePlatform::IosSimulator,
            filters,
            None,
            false,
        )
    };
    for (skipped, count) in [("YES", 0), ("NO", 1)] {
        fs::write(&scheme, format!(r#"<Scheme><TestAction><Testables><TestableReference skipped="{skipped}"><BuildableReference BlueprintName="ScampIntentTests"/></TestableReference></Testables></TestAction></Scheme>"#)).unwrap();
        for filters in [vec![], vec!["ScampIntentTests".to_string()]] {
            let selection = selected(&filters);
            assert_eq!(selection.host_apps.len(), count);
            assert_eq!(selection.ui_test_targets.len(), count);
        }
    }
}

#[test]
fn dotted_unit_target_filter_does_not_select_the_ui_host() {
    let target = |name: &str, kind: &str| ResolvedPbxTarget {
        name: name.into(),
        product_name: name.into(),
        id: name.into(),
        product_type: format!("com.apple.product-type.bundle.{kind}"),
        ..Default::default()
    };
    let proj = PbxProject {
        targets: vec![
            target("App.Tests", "unit-test"),
            target("App.UI", "ui-testing"),
        ],
        ..Default::default()
    };
    let active =
        |filter: &str| select_active_ui_test_targets(&proj, None, &[], &[filter.to_string()]);
    assert!(active("App.Tests/AuthSuite/testLogin").is_empty());
    assert_eq!(active("App.UI/AuthSuite/testLogin")[0].name, "App.UI");
}

#[test]
fn only_confirmed_build_failure_marks_the_error_stage() {
    // Xcode 27.2 reports the same test action failure for a link error and an assertion.
    let mut r = loaded_report(
        false,
        "Testing failed:\n\tUndefined symbol: _XCLoomMissingPrice\n\tTesting cancelled because the build failed.\n\n** TEST FAILED **\n",
        Err(anyhow::anyhow!("unavailable")), Ok(Vec::new()),
    );
    assert!(r.to_json_document().unwrap()["error"]
        .get("stage")
        .is_none());
    r.test_build_failed = true;
    let doc = r.to_json_document().unwrap();
    assert_eq!(doc["error"]["code"], "test_failed");
    assert_eq!(doc["error"]["stage"], "build");
    assert_eq!(
        doc["error"]["message"],
        "Undefined symbol: _XCLoomMissingPrice"
    );
    assert_eq!(doc["executed"], 0);
    assert!(
        crate::test_extras_cli::render_test_human_report(&Default::default(), &r)
            .contains("build failed before any test ran")
    );
    // A retry can fail to build after previous attempts already reported failures.
    r.failed = 1;
    r.executed = 1;
    let err = &r.to_json_document().unwrap()["error"];
    assert!(err.get("stage").is_none());
    assert_eq!(err["message"], "1 of 1 test(s) failed");
    r.completeness.report_incomplete = Some("incomplete".into());
    let err = &r.to_json_document().unwrap()["error"];
    assert_eq!(err["code"], "test_report_incomplete");
    assert!(err.get("stage").is_none());
}
