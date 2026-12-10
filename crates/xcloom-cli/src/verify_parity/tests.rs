use super::*;
use xcloom_direct::DirectInvalidInputKind;

#[test]
fn invalid_scheme_and_configuration_fail_closed_with_empty_fallbacks() {
    xcloom_direct::product_spec::live::test_specs::assume_matched();
    let td = tempfile::tempdir().unwrap();
    let xp = td.path().join("Demo.xcodeproj");
    let app_dir = td.path().join("Demo");
    std::fs::create_dir_all(xp.join("xcshareddata/xcschemes")).unwrap();
    std::fs::create_dir_all(&app_dir).unwrap();
    std::fs::write(app_dir.join("App.swift"), "import Foundation\n").unwrap();
    let pbxproj = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; };
		B001 = { isa = PBXBuildFile; fileRef = F001; };
		P001 = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = Demo.app; sourceTree = BUILT_PRODUCTS_DIR; };
		G002 = { isa = PBXGroup; children = ( F001, ); path = Demo; sourceTree = "<group>"; };
		G001 = { isa = PBXGroup; children = ( G002, P001, ); sourceTree = "<group>"; };
		S001 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = ( B001, ); runOnlyForDeploymentPostprocessing = 0; };
		C001 = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = "$(TARGET_NAME)"; PRODUCT_BUNDLE_IDENTIFIER = com.example.demo; GENERATE_INFOPLIST_FILE = YES; SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SWIFT_VERSION = 5.0; }; name = Debug; };
		C002 = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = "$(TARGET_NAME)"; PRODUCT_BUNDLE_IDENTIFIER = com.example.demo; GENERATE_INFOPLIST_FILE = YES; SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SWIFT_VERSION = 5.0; }; name = Release; };
		CL01 = { isa = XCConfigurationList; buildConfigurations = ( C001, C002, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release; };
		T001 = { isa = PBXNativeTarget; buildConfigurationList = CL01; buildPhases = ( S001, ); buildRules = (); dependencies = (); name = Demo; productName = Demo; productReference = P001; productType = "com.apple.product-type.application"; };
		CL00 = { isa = XCConfigurationList; buildConfigurations = ( C001, C002, ); defaultConfigurationIsVisible = 0; defaultConfigurationName = Release; };
		PRJ1 = { isa = PBXProject; buildConfigurationList = CL00; compatibilityVersion = "Xcode 14.0"; developmentRegion = en; mainGroup = G001; targets = ( T001, ); };
	};
	rootObject = PRJ1;
}
"#;
    std::fs::write(xp.join("project.pbxproj"), pbxproj).unwrap();
    std::fs::write(
        xp.join("xcshareddata/xcschemes/Demo.xcscheme"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7"><BuildAction><BuildActionEntries><BuildActionEntry buildForRunning="YES"><BuildableReference BlueprintIdentifier="T001" BuildableName="Demo.app" BlueprintName="Demo" ReferencedContainer="container:Demo.xcodeproj"/></BuildActionEntry></BuildActionEntries></BuildAction></Scheme>"#,
    )
    .unwrap();

    // Case 1: typoed `--configuration Relase`
    let bad_cfg = inspect_direct_parity_preflight(&DirectParityInspectRequest {
        repo_real: td.path(),
        vcfg: None,
        scheme: "Demo",
        platform: ApplePlatform::IosSimulator,
        configuration: "Relase",
        mode: "build",
        untrusted_pr: false,
        has_direct_device_signing: false,
        cloned_source_packages_dirs: &[],
        developer_dir: None,
        project_path: Some(&xp),
        cache_dir: None,
        extra_build_settings: &BTreeMap::new(),
    })
    .unwrap();
    assert_eq!(
        bad_cfg.invalid_input_kind,
        Some(DirectInvalidInputKind::UnknownConfiguration)
    );
    assert!(
        bad_cfg.fallbacks.is_empty(),
        "typoed configuration must emit empty fallbacks, got: {:?}",
        bad_cfg.fallbacks
    );
    let (cfg_code, _) = classify_parity_failure(
        false,
        bad_cfg
            .invalid_input_kind
            .map(|_| bad_cfg.fallback_reason.as_deref()),
        "ok",
        None,
        None,
        false,
        false,
    )
    .unwrap();
    assert_eq!(cfg_code, "invalid_input");

    // Case 2: typoed `--scheme Demoo`
    let bad_scheme = inspect_direct_parity_preflight(&DirectParityInspectRequest {
        repo_real: td.path(),
        vcfg: None,
        scheme: "Demoo",
        platform: ApplePlatform::IosSimulator,
        configuration: "Debug",
        mode: "build",
        untrusted_pr: false,
        has_direct_device_signing: false,
        cloned_source_packages_dirs: &[],
        developer_dir: None,
        project_path: Some(&xp),
        cache_dir: None,
        extra_build_settings: &BTreeMap::new(),
    })
    .unwrap();
    assert_eq!(
        bad_scheme.invalid_input_kind,
        Some(DirectInvalidInputKind::UnknownScheme)
    );
    assert!(
        bad_scheme.fallbacks.is_empty(),
        "typoed scheme must emit empty fallbacks, got: {:?}",
        bad_scheme.fallbacks
    );
    let (scheme_code, _) = classify_parity_failure(
        false,
        bad_scheme
            .invalid_input_kind
            .map(|_| bad_scheme.fallback_reason.as_deref()),
        "failed",
        None,
        None,
        false,
        false,
    )
    .unwrap();
    assert_eq!(scheme_code, "invalid_input");
}

#[test]
fn format_human_parity_report_renders_status_counts_dimensions_and_fallbacks() {
    use xcloom_core::parity_types::{
        FallbackAttribution, SettingOwnershipCounts, StructuredFallback,
    };
    use xcloom_pack::diff_oracle::ArchiveDiffReport;
    use xcloom_pack::verify_parity::ActivityLogCoverageReport;

    let report = VerifyParityReport {
        ok: false,
        parity_level: "full_4d".into(),
        claims_full_equivalence: false,
        repo: "/repo/Demo".into(),
        scheme: "Demo".into(),
        configuration: "Release".into(),
        platform: "ios".into(),
        project_kind: "xcodeproj".into(),
        resolved_project_path: "/repo/Demo/Demo.xcodeproj".into(),
        direct_eligible: false,
        fallback_reason: Some("custom build phase".into()),
        xcode_spec_status: "matched".into(),
        build_order_targets: vec!["Demo".into()],
        delegated_targets: vec![],
        compiler_settings_and_plan: CompilerSettingsAndPlanDimension {
            show_build_settings_status: "ok".into(),
            show_build_settings_error: None,
            setting_ownership: vec![],
            ownership_counts: SettingOwnershipCounts {
                modeled: 12,
                indirect: 3,
                no_product_effect: 5,
                guarded: 1,
                unmodeled: 2,
            },
            setting_diffs: vec![],
            activity_log_coverage: ActivityLogCoverageReport {
                log_found: true,
                log_path: Some("/tmp/run.xcactivitylog".into()),
                total_targets: 1,
                targets_with_driver_lines: 1,
                coverage_summary: "1 of 1 targets had driver lines".into(),
                parse_error: None,
                driver_line_counts_by_target: BTreeMap::new(),
                driver_lines: vec![],
            },
        },
        artifact_parity: Some(ArtifactParityDimension {
            kind: "app".into(),
            equivalent: false,
            mismatch_count: 2,
            file_list_mismatch_count: 1,
            self_diff_baseline_paths: vec!["Info.plist".into()],
            self_diff_baseline_plist_keys: vec![],
            diff_report: ArchiveDiffReport {
                equivalent: false,
                structurally_equivalent: false,
                content_equivalent: false,
                mismatches: vec![],
                normalized: vec![],
                summary: serde_json::json!({}),
            },
        }),
        symbolication_parity: Some(SymbolicationParityDimension {
            status: "unavailable".into(),
            ok: true,
            checked_binaries: 0,
            skipped_reason: Some("no .dSYM emitted".into()),
            report: None,
        }),
        fallbacks: vec![StructuredFallback {
            code: "direct_unmodeled_script".into(),
            category: "script".into(),
            attribution: FallbackAttribution::AppRepoDocs,
            target: Some("Demo".into()),
            reason: "custom script phase".into(),
            owner_action: "declare outputs".into(),
        }],
        notes: vec![],
        redacted_report_path: Some("/tmp/redacted.json".into()),
    };

    let text = format_human_parity_report(&report);
    assert!(
        text.contains(
            "xcloom verify parity [FAIL] (level=full_4d, full_equivalence=false, direct_eligible=false)"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "settings: Modeled=12 Indirect=3 NoProductEffect=5 Guarded=1 Unmodeled=2 (showBuildSettings=ok, diffs=0)"
        ),
        "{text}"
    );
    assert!(
        text.contains("activity log: 1 of 1 targets had driver lines"),
        "{text}"
    );
    assert!(
        text.contains(
            "artifact parity (app): equivalent=false mismatches=2 file_list_mismatches=1 self_diff_paths=1"
        ),
        "{text}"
    );
    assert!(
        text.contains("symbolication parity: status=unavailable ok=true checked_binaries=0")
            && text.contains("note: no .dSYM emitted"),
        "{text}"
    );
    assert!(
        text.contains(
            "[direct_unmodeled_script] (app_repo_docs, target=Demo): custom script phase -> declare outputs"
        ),
        "{text}"
    );
    assert!(
        text.contains("redacted report: /tmp/redacted.json"),
        "{text}"
    );
}
