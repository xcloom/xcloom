use super::redact::{
    redact_parity_report, redact_setting_value, redact_value_hash, write_redacted_report_atomic,
    RedactionContext,
};
use super::signing::{
    plan_full_signing_alignment, sign_app_tree_with_matched_keychainless, FullSigningAlignment,
    MatchedKeychainlessSigningContext,
};
use super::{
    build_show_build_settings_args, classify_parity_failure, collect_activity_log_coverage,
    native_xcodebuild_build_args, parse_show_build_settings_json, ActivityLogCoverageReport,
    ArtifactParityDimension, BuildSettingDiffEntry, CompilerSettingsAndPlanDimension,
    SymbolicationParityDimension, VerifyParityReport, XcodebuildParityTarget,
    NATIVE_BUILD_DEBUG_DYLIB_NORMALIZATION_NOTE,
};
use crate::archive_parity::{
    BinarySymbolicationCheck, SymbolProbeResult, SymbolicationFrame, SymbolicationParityReport,
};
use crate::diff_oracle::ArchiveDiffReport;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;
use xcloom_core::parity_types::{
    FallbackAttribution, SettingOwnershipBucket, SettingOwnershipCounts, SettingOwnershipEntry,
    StructuredFallback, XcspecOptionTypeInfo,
};
use xcloom_core::trace::ActivityLogDriverLine;
use xcloom_test_support::PlistWriteNoSyncExt;

fn xcspec_info(option_type: &str, enum_values: &[&str]) -> XcspecOptionTypeInfo {
    XcspecOptionTypeInfo {
        option_type: Some(option_type.to_string()),
        enum_values: enum_values.iter().map(|s| (*s).to_string()).collect(),
        tool: None,
    }
}

#[test]
fn show_build_settings_args_isolate_derived_data_and_never_use_dry_run() {
    let args = build_show_build_settings_args(
        ("-project", Path::new("/repo/App.xcodeproj")),
        "App",
        "Debug",
        ApplePlatform::IosSimulator,
        Path::new("/cache/verify-parity/dd"),
    );
    assert!(args.contains(&"-showBuildSettings".to_string()));
    assert!(args.contains(&"-json".to_string()));
    assert!(args.contains(&"-derivedDataPath".to_string()));
    assert!(args.contains(&"/cache/verify-parity/dd".to_string()));
    assert!(args.contains(&"-disableAutomaticPackageResolution".to_string()));
    assert!(!args.iter().any(|a| a == "-dry-run"));
}

#[test]
fn parse_show_build_settings_json_handles_real_xcode_array_shape() {
    let raw = br#"
note: Using codesigning identity override
[
  {
    "action": "build",
    "target": "DemoApp",
    "buildSettings": {
      "SWIFT_OPTIMIZATION_LEVEL": "-O",
      "CLANG_ENABLE_OBJC_ARC": "YES"
    }
  }
]
"#;
    let parsed = parse_show_build_settings_json(raw).unwrap();
    assert_eq!(parsed["DemoApp"]["SWIFT_OPTIMIZATION_LEVEL"], "-O");
    assert_eq!(parsed["DemoApp"]["CLANG_ENABLE_OBJC_ARC"], "YES");
}

#[test]
fn redact_parity_report_preserves_booleans_and_enums_and_never_leaks_secrets_or_paths() {
    let mut xcspec: BTreeMap<String, XcspecOptionTypeInfo> = BTreeMap::new();
    xcspec.insert(
        "CLANG_ENABLE_OBJC_ARC".to_string(),
        xcspec_info("Boolean", &[]),
    );
    xcspec.insert(
        "SWIFT_COMPILATION_MODE".to_string(),
        xcspec_info("Enumeration", &["singlefile", "wholemodule"]),
    );
    xcspec.insert(
        "SWIFT_ACTIVE_COMPILATION_CONDITIONS".to_string(),
        xcspec_info("StringList", &[]),
    );
    xcspec.insert("OTHER_CFLAGS".to_string(), xcspec_info("StringList", &[]));
    xcspec.insert(
        "CODE_SIGN_IDENTITY".to_string(),
        xcspec_info("CodeSignIdentity", &[]),
    );

    // Direct unit checks on redact_setting_value
    assert_eq!(
        redact_setting_value("CLANG_ENABLE_OBJC_ARC", "YES", &xcspec),
        "YES"
    );
    assert_eq!(
        redact_setting_value("SWIFT_COMPILATION_MODE", "wholemodule", &xcspec),
        "wholemodule"
    );
    // Injected non-enum value under an Enumeration key must still be redacted.
    let injected_enum =
        redact_setting_value("SWIFT_COMPILATION_MODE", "/Users/alice/evil", &xcspec);
    assert!(injected_enum.starts_with("len="), "{injected_enum}");
    assert!(!injected_enum.contains("alice"));
    assert_eq!(
        redact_setting_value(
            "SWIFT_ACTIVE_COMPILATION_CONDITIONS",
            "SECRET_BETA_FLAG INTERNAL_API",
            &xcspec
        ),
        redact_value_hash("SECRET_BETA_FLAG INTERNAL_API")
    );

    let vol_prefix = format!("/{}olumes/", 'V');
    let vol_root = format!("{vol_prefix}CorpDrive/Secrets");
    let gh_tok = format!("{}_{}", "ghp", "SuperSecretGitHubToken12345");
    let report = VerifyParityReport {
        ok: true,
        parity_level: "fast_preview".to_string(),
        claims_full_equivalence: false,
        repo: "/Users/alice/work/SecretPay".to_string(),
        scheme: "SecretPayProd".to_string(),
        configuration: "Release".to_string(),
        platform: "ios".to_string(),
        project_kind: "xcodeproj".to_string(),
        resolved_project_path: "/Users/alice/work/SecretPay/SecretPay.xcodeproj".to_string(),
        direct_eligible: false,
        fallback_reason: Some(
            "SecretPayApp: OTHER_CFLAGS = -DAPI_SECRET=hunter2 -I/Users/alice/private/headers"
                .to_string(),
        ),
        xcode_spec_status: "matched".to_string(),
        build_order_targets: vec![
            "InternalBillingKit".to_string(),
            "SecretPayApp".to_string(),
        ],
        delegated_targets: vec!["InternalBillingKit".to_string()],
        compiler_settings_and_plan: CompilerSettingsAndPlanDimension {
            show_build_settings_status: "ok".to_string(),
            show_build_settings_error: None,
            setting_ownership: vec![
                SettingOwnershipEntry {
                    target: "SecretPayApp".to_string(),
                    setting: "CLANG_ENABLE_OBJC_ARC".to_string(),
                    value: "YES".to_string(),
                    ownership: SettingOwnershipBucket::Modeled,
                    owner: Some("Engine".to_string()),
                    xcspec_type: Some("Boolean".to_string()),
                    tool: Some("clang".to_string()),
                    triggers_fallback: false,
                },
                SettingOwnershipEntry {
                    target: "SecretPayApp".to_string(),
                    setting: "SWIFT_COMPILATION_MODE".to_string(),
                    value: "wholemodule".to_string(),
                    ownership: SettingOwnershipBucket::Modeled,
                    owner: Some("Swift".to_string()),
                    xcspec_type: Some("Enumeration".to_string()),
                    tool: Some("swift".to_string()),
                    triggers_fallback: false,
                },
                SettingOwnershipEntry {
                    target: "SecretPayApp".to_string(),
                    setting: "SWIFT_ACTIVE_COMPILATION_CONDITIONS".to_string(),
                    value: "SECRET_BETA_FLAG INTERNAL_API".to_string(),
                    ownership: SettingOwnershipBucket::Modeled,
                    owner: Some("Engine".to_string()),
                    xcspec_type: Some("StringList".to_string()),
                    tool: Some("swift".to_string()),
                    triggers_fallback: false,
                },
                SettingOwnershipEntry {
                    target: "SecretPayApp".to_string(),
                    setting: "OTHER_CFLAGS".to_string(),
                    value: "-DAPI_SECRET=hunter2 -I/Users/alice/private/headers".to_string(),
                    ownership: SettingOwnershipBucket::Unmodeled,
                    owner: None,
                    xcspec_type: Some("StringList".to_string()),
                    tool: Some("clang".to_string()),
                    triggers_fallback: true,
                },
                SettingOwnershipEntry {
                    target: "InternalBillingKit".to_string(),
                    setting: "CODE_SIGN_IDENTITY".to_string(),
                    value: "Apple Distribution: Acme Corp (AB12CD34EF)".to_string(),
                    ownership: SettingOwnershipBucket::Unmodeled,
                    owner: None,
                    xcspec_type: Some("CodeSignIdentity".to_string()),
                    tool: Some("codesign".to_string()),
                    triggers_fallback: false,
                },
            ],
            ownership_counts: SettingOwnershipCounts {
                modeled: 3,
                indirect: 0,
                no_product_effect: 0,
                guarded: 0,
                unmodeled: 2,
            },
            setting_diffs: vec![BuildSettingDiffEntry {
                target: "SecretPayApp".to_string(),
                setting: "SWIFT_ACTIVE_COMPILATION_CONDITIONS".to_string(),
                ownership: SettingOwnershipBucket::Modeled,
                direct_value: Some("SECRET_BETA_FLAG".to_string()),
                xcodebuild_value: Some("SECRET_BETA_FLAG INTERNAL_API".to_string()),
            }],
            activity_log_coverage: ActivityLogCoverageReport {
                log_found: true,
                log_path: Some(
                    "/Users/alice/Library/Developer/Xcode/DerivedData/SecretPay-abc/Logs/Build/1.xcactivitylog"
                        .to_string(),
                ),
                parse_error: None,
                targets_with_driver_lines: 1,
                total_targets: 2,
                coverage_summary: "1 of 2 targets had driver lines".to_string(),
                driver_line_counts_by_target: BTreeMap::from([("SecretPayApp".to_string(), 3)]),
                driver_lines: vec![ActivityLogDriverLine {
                    target: "SecretPayApp".to_string(),
                    tool: "swift-frontend".to_string(),
                    title: "Compile SecretPayApp.swift (arm64)".to_string(),
                    command_line: format!(
                        "/Users/alice/work/SecretPay/swiftc -D{gh_tok} {vol_root}/signing.p12"
                    ),
                    flags: vec![
                        "-O".to_string(),
                        "-DSECRET_BETA_FLAG".to_string(),
                        "-I/Users/alice/private".to_string(),
                    ],
                }],
            },
        },
        artifact_parity: None,
        symbolication_parity: None,
        fallbacks: vec![
            StructuredFallback {
                code: "unmodeled-setting".to_string(),
                category: "unmodeled-setting".to_string(),
                target: Some("SecretPayApp".to_string()),
                reason: format!(
                    "SecretPayApp: OTHER_CFLAGS = -DAPI_SECRET=hunter2 -I{vol_root}/signing.p12"
                ),
                attribution: FallbackAttribution::XcloomPr,
                owner_action: "Add compiler/linker modeling for this build setting in xcloom-direct"
                    .to_string(),
            },
            StructuredFallback {
                code: "device-signing-required".to_string(),
                category: "device-signing-required".to_string(),
                target: Some("InternalBillingKit".to_string()),
                reason: format!(
                    "bundle com.acme.secretpay.prod team AB12CD34EF token {gh_tok} {st_tok} {xc_tok} Bearer SuperSecretJwtToken path /var/folders/xy/tmp/DerivedData",
                    gh_tok = format_args!("{}_{}", "ghp", "SuperSecretGitHubToken12345"),
                    st_tok = format_args!("{}_{}", "sk_live", "TopSecretStripeKey999"),
                    xc_tok = format_args!("{}_{}", "xcl", "PrivateApiToken777"),
                ),
                attribution: FallbackAttribution::AppXcloomJsonPr,
                owner_action: "Provide signing certificate and profile".to_string(),
            },
        ],
        notes: vec!["PEM block -----BEGIN PRIVATE KEY----- must vanish".to_string()],
        redacted_report_path: None,
    };

    let ctx = RedactionContext {
        repo_paths: vec![PathBuf::from("/Users/alice/work/SecretPay")],
        extra_paths: vec![PathBuf::from(&vol_root)],
        team_ids: BTreeSet::from(["AB12CD34EF".to_string()]),
        bundle_ids: BTreeSet::from(["com.acme.secretpay.prod".to_string()]),
        target_names: BTreeSet::from([
            "InternalBillingKit".to_string(),
            "SecretPayApp".to_string(),
        ]),
        scheme_name: Some("SecretPayProd".to_string()),
        extra_literals: BTreeSet::new(),
    };

    let red1 = redact_parity_report(&report, &xcspec, &ctx);
    let red2 = redact_parity_report(&report, &xcspec, &ctx);
    let json1 = serde_json::to_string_pretty(&red1).unwrap();
    let json2 = serde_json::to_string_pretty(&red2).unwrap();
    assert_eq!(json1, json2, "redaction must be 100% deterministic");

    // Negative assertions: none of these sensitive strings may survive anywhere in the redacted JSON.
    for forbidden in [
        "/Users/",
        vol_prefix.as_str(),
        "/var/folders/",
        "alice",
        "CorpDrive",
        "SecretPay",
        "InternalBillingKit",
        "com.acme.secretpay.prod",
        "AB12CD34EF",
        "hunter2",
        "SECRET_BETA_FLAG",
        "INTERNAL_API",
        "ghp_",
        "SuperSecretGitHubToken",
        "sk_live_",
        "TopSecretStripeKey",
        "xcl_PrivateApiToken",
        "SuperSecretJwtToken",
        "PRIVATE KEY",
        "signing.p12",
    ] {
        assert!(
            !json1.contains(forbidden),
            "redacted report leaked forbidden token '{forbidden}':\n{json1}"
        );
    }

    // Positive assertions: deterministic anonymization and preserved booleans/enums.
    assert_eq!(red1.build_order_targets, vec!["target_01", "target_02"]);
    let arc_entry = red1
        .compiler_settings_and_plan
        .setting_ownership
        .iter()
        .find(|e| e.setting == "CLANG_ENABLE_OBJC_ARC")
        .unwrap();
    assert_eq!(arc_entry.target, "target_02");
    assert_eq!(arc_entry.value, "YES");

    let mode_entry = red1
        .compiler_settings_and_plan
        .setting_ownership
        .iter()
        .find(|e| e.setting == "SWIFT_COMPILATION_MODE")
        .unwrap();
    assert_eq!(mode_entry.value, "wholemodule");

    let cond_entry = red1
        .compiler_settings_and_plan
        .setting_ownership
        .iter()
        .find(|e| e.setting == "SWIFT_ACTIVE_COMPILATION_CONDITIONS")
        .unwrap();
    assert!(cond_entry.value.starts_with("len="));
    assert!(cond_entry.value.contains(",sha256="));
}

#[test]
fn write_redacted_report_atomic_refuses_symlinks_and_writes_regular_files() {
    let td = tempfile::tempdir().unwrap();
    let target_file = td.path().join("real.json");
    let link_file = td.path().join("link.json");
    std::fs::write(&target_file, b"untouched").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target_file, &link_file).unwrap();

    let empty = VerifyParityReport {
        ok: true,
        parity_level: "fast_preview".to_string(),
        claims_full_equivalence: false,
        repo: "<REDACTED_REPO>".to_string(),
        scheme: "scheme_01".to_string(),
        configuration: "Debug".to_string(),
        platform: "ios-simulator".to_string(),
        project_kind: "xcodeproj".to_string(),
        resolved_project_path: "<REDACTED_PATH>".to_string(),
        direct_eligible: true,
        fallback_reason: None,
        xcode_spec_status: "matched".to_string(),
        build_order_targets: Vec::new(),
        delegated_targets: Vec::new(),
        compiler_settings_and_plan: CompilerSettingsAndPlanDimension {
            show_build_settings_status: "ok".to_string(),
            show_build_settings_error: None,
            setting_ownership: Vec::new(),
            ownership_counts: SettingOwnershipCounts::default(),
            setting_diffs: Vec::new(),
            activity_log_coverage: ActivityLogCoverageReport {
                log_found: false,
                log_path: None,
                parse_error: None,
                targets_with_driver_lines: 0,
                total_targets: 0,
                coverage_summary: "0 of 0 targets had driver lines".to_string(),
                driver_line_counts_by_target: BTreeMap::new(),
                driver_lines: Vec::new(),
            },
        },
        artifact_parity: None,
        symbolication_parity: None,
        fallbacks: Vec::new(),
        notes: Vec::new(),
        redacted_report_path: None,
    };

    #[cfg(unix)]
    {
        let err = write_redacted_report_atomic(&link_file, &empty).unwrap_err();
        assert!(err.to_string().contains("symlink"), "{err:#}");
        assert_eq!(std::fs::read(&target_file).unwrap(), b"untouched");
    }

    let ok_path = td.path().join("out/report.json");
    write_redacted_report_atomic(&ok_path, &empty).unwrap();
    let parsed: VerifyParityReport =
        serde_json::from_slice(&std::fs::read(&ok_path).unwrap()).unwrap();
    assert_eq!(parsed.parity_level, "fast_preview");
}

#[test]
fn activity_log_coverage_reports_honest_zero_when_missing() {
    let td = tempfile::tempdir().unwrap();
    let cov = collect_activity_log_coverage(
        &[td.path().to_path_buf()],
        None,
        &["App".to_string(), "CoreKit".to_string()],
    );
    assert!(!cov.log_found);
    assert!(cov.parse_error.is_none());
    assert_eq!(cov.targets_with_driver_lines, 0);
    assert_eq!(cov.total_targets, 2);
    assert_eq!(cov.coverage_summary, "0 of 2 targets had driver lines");
}

#[test]
fn redact_parity_report_closes_all_six_leak_classes() {
    let mut xcspec: BTreeMap<String, XcspecOptionTypeInfo> = BTreeMap::new();
    xcspec.insert(
        "EMPTY_ENUM_SETTING".to_string(),
        xcspec_info("Enumeration", &[]),
    );
    xcspec.insert(
        "CODE_SIGN_IDENTITY".to_string(),
        xcspec_info("CodeSignIdentity", &[]),
    );
    xcspec.insert("OTHER_CFLAGS".to_string(), xcspec_info("StringList", &[]));

    // Leak class 5: Enumeration with empty enum_values MUST fail closed (hash, not passthrough).
    let empty_enum_red = redact_setting_value("EMPTY_ENUM_SETTING", "SecretVendorMode", &xcspec);
    assert!(
        empty_enum_red.starts_with("len=") && empty_enum_red.contains(",sha256="),
        "empty-enum setting must hash, got: {empty_enum_red}"
    );
    assert!(!empty_enum_red.contains("SecretVendorMode"));

    let report = VerifyParityReport {
        ok: false,
        parity_level: "full_4d".to_string(),
        claims_full_equivalence: false,
        repo: "/Users/alice/Food Truck/SecretPay".to_string(),
        scheme: "SecretPayProd".to_string(),
        configuration: "AcmeStaging".to_string(),
        platform: "ios".to_string(),
        project_kind: "xcodeproj".to_string(),
        resolved_project_path: "/Users/alice/Food Truck/SecretPay/SecretPay.xcodeproj".to_string(),
        direct_eligible: false,
        // Leak class 2: multi-entry `; [` fallback_reason + `": "` inside CODE_SIGN_IDENTITY value.
        fallback_reason: Some(
            "unsupported direct-engine build rule [code-sign-identity]: CODE_SIGN_IDENTITY = Apple Distribution: Acme Corp (ZZ99YY88XX) (SecretPayApp); [unmodeled-setting]: OTHER_CFLAGS = -DAPI_SECRET=hunter2 (SecretPayApp)".to_string(),
        ),
        xcode_spec_status: "matched".to_string(),
        build_order_targets: vec!["SecretPayApp".to_string(), "SecretPayWidget".to_string()],
        delegated_targets: vec!["SecretPayWidget".to_string()],
        compiler_settings_and_plan: CompilerSettingsAndPlanDimension {
            show_build_settings_status: "ok".to_string(),
            show_build_settings_error: None,
            setting_ownership: vec![SettingOwnershipEntry {
                target: "SecretPayApp".to_string(),
                setting: "EMPTY_ENUM_SETTING".to_string(),
                value: "SecretVendorMode".to_string(),
                ownership: SettingOwnershipBucket::Unmodeled,
                owner: None,
                xcspec_type: Some("Enumeration".to_string()),
                tool: Some("swift".to_string()),
                triggers_fallback: true,
            }],
            ownership_counts: SettingOwnershipCounts {
                modeled: 0,
                indirect: 0,
                no_product_effect: 0,
                guarded: 0,
                unmodeled: 1,
            },
            setting_diffs: Vec::new(),
            activity_log_coverage: ActivityLogCoverageReport {
                log_found: true,
                log_path: Some(
                    "/Users/alice/Food Truck/DerivedData/Logs/Build/run1.xcactivitylog".to_string(),
                ),
                parse_error: None,
                targets_with_driver_lines: 1,
                total_targets: 2,
                coverage_summary: "1 of 2 targets had driver lines".to_string(),
                driver_line_counts_by_target: BTreeMap::from([("SecretPayApp".to_string(), 1)]),
                // Leak class 4: driver_lines[].title filename + -Xcc/-Xlinker/-Xfrontend/-module-name.
                driver_lines: vec![ActivityLogDriverLine {
                    target: "SecretPayApp".to_string(),
                    tool: "swift-frontend".to_string(),
                    title: "Compile SecretBillingEngine.swift (arm64)".to_string(),
                    command_line: "/Users/alice/Food Truck/swift-frontend -Xcc -DSECRET_FLAG=1 -module-name SecretBillingKit".to_string(),
                    flags: vec![
                        "-O".to_string(),
                        "-Xcc".to_string(),
                        "-DSECRET_FLAG=1".to_string(),
                        "-Xlinker".to_string(),
                        "-rpath=/Users/alice/Food Truck/Libs".to_string(),
                        "-Xfrontend".to_string(),
                        "-internal-secret-opt".to_string(),
                        "-module-name".to_string(),
                        "SecretBillingKit".to_string(),
                    ],
                }],
            },
        },
        artifact_parity: Some(ArtifactParityDimension {
            kind: "xcarchive".to_string(),
            equivalent: false,
            self_diff_baseline_paths: vec![
                "Products/Applications/SecretPay.app/SecretPay".to_string(),
            ],
            // Leak class 1: unredacted bundle paths in self_diff_baseline_plist_keys.
            self_diff_baseline_plist_keys: vec![
                "Products/Applications/SecretPay.app/Info.plist:CFBundleVersion".to_string(),
                "Products/Applications/SecretPay.app/PlugIns/SecretPayWidget.appex/Info.plist:BuildMachineOSBuild".to_string(),
            ],
            mismatch_count: 0,
            file_list_mismatch_count: 0,
            diff_report: ArchiveDiffReport {
                equivalent: true,
                structurally_equivalent: true,
                content_equivalent: true,
                mismatches: Vec::new(),
                normalized: Vec::new(),
                summary: serde_json::json!({"lhs_entries": 4, "rhs_entries": 4}),
            },
        }),
        // Leak class 3: raw Swift symbols and file:line in symbolication_parity.report.mismatches.
        symbolication_parity: Some(SymbolicationParityDimension {
            ok: false,
            status: "failed".to_string(),
            checked_binaries: 1,
            report: Some(SymbolicationParityReport {
                passed: false,
                binaries_checked: vec![BinarySymbolicationCheck {
                    bundle_rel_path: "Products/Applications/SecretPay.app".to_string(),
                    binary_name: "SecretPay".to_string(),
                    lhs_uuids: BTreeSet::from(["AAA".to_string()]),
                    lhs_dsym_uuids: BTreeSet::from(["AAA".to_string()]),
                    rhs_uuids: BTreeSet::from(["BBB".to_string()]),
                    rhs_dsym_uuids: BTreeSet::from(["BBB".to_string()]),
                    uuid_parity_ok: true,
                    stripped_uuid_preserved: true,
                    probes: vec![SymbolProbeResult {
                        symbol_query: "SecretBilling.chargeCard".to_string(),
                        arch: "arm64".to_string(),
                        lhs_entry_frames: vec![SymbolicationFrame {
                            symbol: "SecretBilling.chargeCard(_:)".to_string(),
                            file_line: Some("CardVault.swift:42".to_string()),
                        }],
                        rhs_entry_frames: vec![SymbolicationFrame {
                            symbol: "SecretBilling.chargeCard(_:)".to_string(),
                            file_line: Some("CardVault.swift:42".to_string()),
                        }],
                        lhs_inline_stacks: vec![vec![SymbolicationFrame {
                            symbol: "SecretBilling.encryptPin(_:)".to_string(),
                            file_line: Some("CardVault.swift:17".to_string()),
                        }]],
                        rhs_inline_stacks: Vec::new(),
                        matched: false,
                    }],
                }],
                dsym_path_leaks: vec![
                    "/Users/alice/Food Truck/SecretPay/CardVault.swift".to_string(),
                ],
                mismatches: vec![
                    "Products/Applications/SecretPay.app/SecretPay: rhs atos failed to symbolicate SecretBilling.chargeCard(_:) at CardVault.swift:42".to_string(),
                    "Products/Applications/SecretPay.app/SecretPay: dSYM leaked /Users/alice/Food Truck/SecretPay/CardVault.swift".to_string(),
                ],
            }),
            skipped_reason: None,
        }),
        fallbacks: vec![StructuredFallback {
            code: "code-sign-identity".to_string(),
            category: "code-sign-identity".to_string(),
            target: Some("SecretPayApp".to_string()),
            reason: "CODE_SIGN_IDENTITY = Apple Distribution: Acme Corp (ZZ99YY88XX); [unmodeled-setting]: OTHER_CFLAGS = -DAPI_SECRET=hunter2".to_string(),
            attribution: FallbackAttribution::AppXcloomJsonPr,
            owner_action: "Provide signing certificate".to_string(),
        }],
        // Leak class 6: multiple Bearer tokens, lowercase PEM header, paths with spaces,
        // 10-char team IDs, <TEAMID>.<bundle>, group.*, ccTLD bundles, extra_literals.
        notes: vec![
            "auth Bearer FirstJwtToken111 and bearer SecondJwtToken222".to_string(),
            "pem -----begin rsa private key----- leaked".to_string(),
            "source /Users/alice/Food Truck/Secret.swift".to_string(),
            "entitlement ZZ99YY88XX.de.firma.secretpay and group.com.acme.secretvault".to_string(),
            "bundles uk.co.secretbank.mobile jp.co.tokyobank.app team QW12ER34TY profile AcmeCorpSigningProfile".to_string(),
        ],
        redacted_report_path: None,
    };

    let ctx = RedactionContext {
        repo_paths: vec![PathBuf::from("/Users/alice/Food Truck/SecretPay")],
        extra_paths: Vec::new(),
        team_ids: BTreeSet::new(),
        bundle_ids: BTreeSet::new(),
        target_names: BTreeSet::from(["SecretPayApp".to_string(), "SecretPayWidget".to_string()]),
        scheme_name: Some("SecretPayProd".to_string()),
        extra_literals: BTreeSet::from([
            "AcmeCorpSigningProfile".to_string(),
            "SecretPay".to_string(),
        ]),
    };

    let red = redact_parity_report(&report, &xcspec, &ctx);
    let json = serde_json::to_string_pretty(&red).unwrap();

    // Non-standard configuration outside Debug/Release MUST be redacted.
    assert!(
        red.configuration.starts_with("config_"),
        "custom configuration must be redacted, got: {}",
        red.configuration
    );

    // Every single secret / identifier across all 6 leak classes MUST be absent.
    for forbidden in [
        "SecretPay",
        "SecretPayWidget",
        "SecretVendorMode",
        "Acme Corp",
        "AcmeStaging",
        "AcmeCorpSigningProfile",
        "ZZ99YY88XX",
        "QW12ER34TY",
        "hunter2",
        "API_SECRET",
        "SecretBilling",
        "chargeCard",
        "CardVault.swift",
        "SecretBillingEngine.swift",
        "SecretBillingKit",
        "SECRET_FLAG",
        "internal-secret-opt",
        "Food Truck",
        "/Users/",
        "alice",
        "FirstJwtToken111",
        "SecondJwtToken222",
        "rsa private key",
        "de.firma.secretpay",
        "group.com.acme.secretvault",
        "uk.co.secretbank.mobile",
        "jp.co.tokyobank.app",
    ] {
        assert!(
            !json.contains(forbidden),
            "redacted report leaked '{forbidden}':\n{json}"
        );
    }

    // Standard safe flag `-O` in driver_lines should remain visible.
    let flags = &red
        .compiler_settings_and_plan
        .activity_log_coverage
        .driver_lines[0]
        .flags;
    assert!(flags.iter().any(|f| f == "-O"), "flags={flags:?}");
    // Symbolication mismatch count is preserved while stripping symbol names.
    let sym_mismatches = &red
        .symbolication_parity
        .as_ref()
        .unwrap()
        .report
        .as_ref()
        .unwrap()
        .mismatches;
    assert_eq!(sym_mismatches.len(), 2);
}

#[test]
fn full_signing_alignment_matrix_covers_simulator_adhoc_and_signed_modes() {
    // Simulator always uses native default signing with codesign verification enabled.
    let sim = plan_full_signing_alignment(ApplePlatform::IosSimulator, false, false, false, false)
        .unwrap();
    assert_eq!(sim, FullSigningAlignment::NativeDefault);
    assert!(!sim.disable_xcodebuild_codesign());
    assert!(sim.verify_codesign());

    // `--adhoc-inspect` aligns BOTH `--archive` and non-archive device builds using Apple codesign.
    for archive in [false, true] {
        let adhoc =
            plan_full_signing_alignment(ApplePlatform::Ios, archive, true, true, false).unwrap();
        assert_eq!(adhoc, FullSigningAlignment::AdhocAppleCodesign);
        assert!(adhoc.disable_xcodebuild_codesign());
        assert!(adhoc.verify_codesign());
    }

    // Real signed device/archive with explicit `--p12`/`--cert`+`--key` and `--profile` matches LHS & RHS.
    for archive in [false, true] {
        let matched =
            plan_full_signing_alignment(ApplePlatform::Ios, archive, false, true, true).unwrap();
        assert_eq!(matched, FullSigningAlignment::MatchedKeychainlessSigning);
        assert!(matched.disable_xcodebuild_codesign());
        assert!(matched.verify_codesign());
    }

    // Real signed device/archive without explicit credentials/profile fails closed rather than
    // comparing unsigned xcodebuild LHS against signed Direct RHS.
    for archive in [false, true] {
        let err = plan_full_signing_alignment(ApplePlatform::Ios, archive, false, true, false)
            .unwrap_err();
        assert!(err.contains("--p12"), "{err}");
    }

    // Device build with neither `--adhoc-inspect` nor signing credentials fails closed.
    let no_creds =
        plan_full_signing_alignment(ApplePlatform::Ios, false, false, false, false).unwrap_err();
    assert!(no_creds.contains("--adhoc-inspect"), "{no_creds}");

    // Non-archive macOS without device signing keeps native default signing.
    let mac =
        plan_full_signing_alignment(ApplePlatform::MacOs, false, false, false, false).unwrap();
    assert_eq!(mac, FullSigningAlignment::NativeDefault);
    assert!(mac.verify_codesign());
}

#[test]
fn classify_parity_failure_distinguishes_invalid_input_incomplete_and_mismatch() {
    // Invalid input beats show_build_settings failure and returns `invalid_input`.
    let (code, msg) = classify_parity_failure(
        false,
        Some(Some("configuration 'Relase' not found")),
        "failed",
        None,
        None,
        false,
        false,
    )
    .unwrap();
    assert_eq!(code, "invalid_input");
    assert!(msg.contains("Relase"));

    // `--full` with 0 artifact mismatches but unavailable symbolication returns `parity_incomplete`.
    let clean_art = ArtifactParityDimension {
        kind: "app".to_string(),
        equivalent: true,
        self_diff_baseline_paths: Vec::new(),
        self_diff_baseline_plist_keys: Vec::new(),
        mismatch_count: 0,
        file_list_mismatch_count: 0,
        diff_report: ArchiveDiffReport {
            equivalent: true,
            structurally_equivalent: true,
            content_equivalent: true,
            mismatches: Vec::new(),
            normalized: Vec::new(),
            summary: serde_json::json!({"lhs_entries": 4, "rhs_entries": 4}),
        },
    };
    let unavail_sym = SymbolicationParityDimension {
        ok: false,
        status: "unavailable".to_string(),
        checked_binaries: 0,
        report: None,
        skipped_reason: Some("no .dSYM bundles emitted".to_string()),
    };
    let (inc_code, inc_msg) = classify_parity_failure(
        true,
        None,
        "ok",
        Some(&clean_art),
        Some(&unavail_sym),
        false,
        false,
    )
    .unwrap();
    assert_eq!(inc_code, "parity_incomplete");
    assert!(inc_msg.contains("0 artifact mismatches"), "{inc_msg}");

    // Actual artifact mismatch still returns `not_equivalent`.
    let mut bad_art = clean_art;
    bad_art.equivalent = false;
    bad_art.mismatch_count = 1;
    let (mis_code, _) = classify_parity_failure(
        true,
        None,
        "ok",
        Some(&bad_art),
        Some(&unavail_sym),
        false,
        false,
    )
    .unwrap();
    assert_eq!(mis_code, "not_equivalent");
}

#[test]
fn matched_keychainless_signing_preserves_strict_subset_compiled_entitlements() {
    use xcloom_sign::der_cms::{build_self_signed_x509_cert_with_ou_der, CodeSignPrivateKey};

    let td = tempfile::tempdir().unwrap();
    let app = crate::preflight::tests::make_valid_appstore_app(td.path(), "SubsetDemo");

    // Place a compiled `.xcent` under DerivedData Intermediates requesting ONLY one app group
    // (a strict subset of the wider provisioning profile below).
    let xcent_dir = td.path().join(
        "xb-dd/Build/Intermediates.noindex/SubsetDemo.build/Release-iphoneos/SubsetDemo.build",
    );
    std::fs::create_dir_all(&xcent_dir).unwrap();
    let mut compiled = plist::Dictionary::new();
    compiled.insert(
        "com.apple.security.application-groups".into(),
        plist::Value::Array(vec![plist::Value::String(
            "group.com.example.shared".into(),
        )]),
    );
    plist::Value::Dictionary(compiled)
        .write_xml_nosync(xcent_dir.join("SubsetDemo.app.xcent"))
        .unwrap();

    // Provisioning profile grants a strict SUPERSET: 2 app groups + associated-domains.
    let key = CodeSignPrivateKey::generate_p256();
    let cert_der = build_self_signed_x509_cert_with_ou_der(
        &key,
        777,
        "Apple Distribution: Subset Test (TEAM123456)",
        "TEAM123456",
        "US",
        -3600,
        86_400 * 30,
    )
    .unwrap();
    let mut prof_ent = plist::Dictionary::new();
    prof_ent.insert(
        "application-identifier".into(),
        plist::Value::String("TEAM123456.com.example.valid".into()),
    );
    prof_ent.insert(
        "com.apple.developer.team-identifier".into(),
        plist::Value::String("TEAM123456".into()),
    );
    prof_ent.insert("get-task-allow".into(), plist::Value::Boolean(false));
    prof_ent.insert("beta-reports-active".into(), plist::Value::Boolean(true));
    prof_ent.insert(
        "com.apple.developer.associated-domains".into(),
        plist::Value::Array(vec![plist::Value::String(
            "applinks:unused.example.com".into(),
        )]),
    );
    prof_ent.insert(
        "com.apple.security.application-groups".into(),
        plist::Value::Array(vec![
            plist::Value::String("group.com.example.shared".into()),
            plist::Value::String("group.com.example.extra".into()),
        ]),
    );
    let mut prof_root = plist::Dictionary::new();
    prof_root.insert("Name".into(), plist::Value::String("Subset Profile".into()));
    prof_root.insert(
        "TeamIdentifier".into(),
        plist::Value::Array(vec![plist::Value::String("TEAM123456".into())]),
    );
    prof_root.insert(
        "DeveloperCertificates".into(),
        plist::Value::Array(vec![plist::Value::Data(cert_der.clone())]),
    );
    prof_root.insert("Entitlements".into(), plist::Value::Dictionary(prof_ent));
    let mut prof_xml = Vec::new();
    plist::to_writer_xml(&mut prof_xml, &plist::Value::Dictionary(prof_root)).unwrap();
    let prof_meta = xcloom_sign::ProvisioningProfileMeta::from_bytes(
        xcloom_test_support::cms_signed_data(&prof_xml),
    )
    .unwrap();

    let ctx = MatchedKeychainlessSigningContext {
        team_id: "TEAM123456".to_string(),
        material: xcloom_sign::SigningMaterial::from_der_and_key(vec![cert_der], key).unwrap(),
        profiles: vec![prof_meta],
    };

    sign_app_tree_with_matched_keychainless(
        &app,
        &ctx,
        Some(&td.path().join("xb-dd")),
        "Release",
        ApplePlatform::Ios,
        &BTreeMap::new(),
    )
    .unwrap();

    let signed_ent = xcloom_sign::read_bundle_embedded_entitlements(&app);
    assert_eq!(
        signed_ent
            .get("application-identifier")
            .and_then(|v| v.as_string()),
        Some("TEAM123456.com.example.valid")
    );
    let groups: Vec<&str> = signed_ent
        .get("com.apple.security.application-groups")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_string()).collect())
        .unwrap_or_default();
    assert_eq!(
        groups,
        vec!["group.com.example.shared"],
        "compiled .xcent strict subset must be preserved without leaking wider profile groups: {signed_ent:?}"
    );
    assert!(
        !signed_ent.contains_key("com.apple.developer.associated-domains"),
        "wider profile associated-domains must not leak when absent from compiled .xcent: {signed_ent:?}"
    );
}

#[test]
fn native_xcodebuild_build_args_normalizes_debug_dylib_and_note_survives_redaction() {
    let target = XcodebuildParityTarget {
        repo_real: Path::new("/tmp/example-app"),
        container_flag: Some(("-project", Path::new("/tmp/example-app/App.xcodeproj"))),
        scheme: "App",
        configuration: "Debug",
        platform: ApplePlatform::IosSimulator,
        developer_dir: None,
    };
    let args = native_xcodebuild_build_args(
        &target,
        Path::new("/tmp/dd"),
        Some(Path::new("/tmp/sp")),
        true,
        true,
    )
    .unwrap();
    assert!(
        args.iter().any(|a| a == "ENABLE_DEBUG_DYLIB=NO"),
        "native xcodebuild build reference must pass ENABLE_DEBUG_DYLIB=NO: {args:?}"
    );
    assert!(args.iter().any(|a| a == "ONLY_ACTIVE_ARCH=YES"));
    assert!(args.iter().any(|a| a == "CODE_SIGNING_ALLOWED=NO"));
    assert!(args
        .iter()
        .any(|a| a == "-disableAutomaticPackageResolution"));

    let report = VerifyParityReport {
        ok: true,
        parity_level: "full_4d".to_string(),
        claims_full_equivalence: false,
        repo: "/Users/alice/work/SecretApp".to_string(),
        scheme: "SecretApp".to_string(),
        configuration: "Debug".to_string(),
        platform: "ios-simulator".to_string(),
        project_kind: "xcodeproj".to_string(),
        resolved_project_path: "/Users/alice/work/SecretApp/SecretApp.xcodeproj".to_string(),
        direct_eligible: true,
        fallback_reason: None,
        xcode_spec_status: "matched".to_string(),
        build_order_targets: vec!["SecretApp".to_string()],
        delegated_targets: Vec::new(),
        compiler_settings_and_plan: CompilerSettingsAndPlanDimension {
            show_build_settings_status: "ok".to_string(),
            show_build_settings_error: None,
            setting_ownership: Vec::new(),
            ownership_counts: SettingOwnershipCounts::default(),
            setting_diffs: Vec::new(),
            activity_log_coverage: ActivityLogCoverageReport {
                log_found: false,
                log_path: None,
                parse_error: None,
                targets_with_driver_lines: 0,
                total_targets: 1,
                coverage_summary: "0 of 1 targets had driver lines".to_string(),
                driver_line_counts_by_target: BTreeMap::new(),
                driver_lines: Vec::new(),
            },
        },
        artifact_parity: None,
        symbolication_parity: None,
        fallbacks: Vec::new(),
        notes: vec![NATIVE_BUILD_DEBUG_DYLIB_NORMALIZATION_NOTE.to_string()],
        redacted_report_path: None,
    };
    let ctx = RedactionContext {
        repo_paths: vec![PathBuf::from("/Users/alice/work/SecretApp")],
        extra_paths: Vec::new(),
        team_ids: BTreeSet::new(),
        bundle_ids: BTreeSet::new(),
        target_names: BTreeSet::from(["SecretApp".to_string()]),
        scheme_name: Some("SecretApp".to_string()),
        extra_literals: BTreeSet::new(),
    };
    let mut xcspec_types: BTreeMap<String, XcspecOptionTypeInfo> = BTreeMap::new();
    xcspec_types.insert(
        "ENABLE_DEBUG_DYLIB".to_string(),
        xcspec_info("Boolean", &[]),
    );
    let redacted = redact_parity_report(&report, &xcspec_types, &ctx);
    assert_eq!(
        redacted.notes,
        vec![NATIVE_BUILD_DEBUG_DYLIB_NORMALIZATION_NOTE.to_string()],
        "ENABLE_DEBUG_DYLIB=NO normalization note must stay verbatim in redacted parity reports"
    );
}
