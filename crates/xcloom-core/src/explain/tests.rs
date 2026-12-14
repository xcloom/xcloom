use super::*;

#[test]
fn clean_build_output_produces_zero_false_positives() {
    let clean = "\
Command line invocation:
/Applications/Xcode.app/Contents/Developer/usr/bin/xcodebuild -scheme DemoApp build
CompileSwift normal arm64 /work/App/ContentView.swift
{\"ok\": true, \"engine_fallback_reason\": null}
** BUILD SUCCEEDED **
";
    let rep = explain_error_text(clean, None);
    assert!(!rep.matched);
    assert!(rep.diagnoses.is_empty());
    assert_eq!(rep.raw_error_count, 0);
    assert_eq!(render_explain_footer(&rep), None);
    assert!(render_explain_human(&rep).contains("No catalog entry matched"));
}

#[test]
fn matches_all_18_error_classes_with_realistic_fixtures() {
    let cases: Vec<(&str, &str, &str)> = vec![
        (
            "0xe800003a",
            "ERROR: Install failed: ApplicationVerificationFailed (0xe800003a): Failed to verify code signature of /var/installd/App.app/PlugIns/Widget.appex : AppExtensionBundleIdentifierPrefix",
            "0xe800003a",
        ),
        (
            "0xe8008015",
            "Unable to install \"DemoApp\": error 0xe8008015 (A valid provisioning profile for this executable was not found.)",
            "0xe8008015",
        ),
        (
            "0xe8008016",
            "ERROR: 0xe8008016: The executable was signed with invalid entitlements.",
            "0xe8008016",
        ),
        (
            "0xe800801c",
            "Failed to install on device (0xe800801c): Provisioning profile \"iOS Team Provisioning Profile\" doesn't include the currently selected device \"My iPhone\".",
            "0xe800801c",
        ),
        (
            "ITMS-90046",
            "ERROR ITMS-90046: \"Invalid Code Signing Entitlements. Your application bundle's signature contains code signing entitlements that are not supported on iOS (get-task-allow).\"",
            "ITMS-90046",
        ),
        (
            "ITMS-90087",
            "ERROR ITMS-90087: \"Unsupported Architectures. The executable for DemoApp.app/Frameworks/CoreSDK.framework contains unsupported architectures '[x86_64]'.\"",
            "ITMS-90087",
        ),
        (
            "ITMS-90208",
            "ERROR ITMS-90208: \"Invalid Bundle. The bundle App.app/PlugIns/Ext.appex does not support the minimum OS Version specified in the Info.plist.\"",
            "ITMS-90208",
        ),
        (
            "ITMS-90111",
            "ERROR ITMS-90111: \"Invalid Toolchain. New apps and app updates must be built with the public (GM) versions of Xcode.\"",
            "ITMS-90111",
        ),
        (
            "ITMS-91053",
            "ITMS-91053: Missing API declaration - Your app's code references FileTimestamp APIs without a PrivacyInfo.xcprivacy declaration.",
            "ITMS-91053",
        ),
        (
            "ITMS-91056",
            "ITMS-91056: Invalid privacy manifest - PrivacyInfo.xcprivacy contains invalid NSPrivacyAccessedAPITypeReasons.",
            "ITMS-91056",
        ),
        (
            "XCLOOM-252",
            "App Store Guideline 2.5.2 residue gate rejected archive: XCLOOM-252-COV binary contains __xcloom_scov section",
            "XCLOOM-252-COV",
        ),
        (
            "Keychain",
            "XCLOOM-SIGN-KEYCHAIN-UNIMPORTED: codesign failed with errSecInternalComponent (User interaction is not allowed)",
            "XCLOOM-SIGN-KEYCHAIN-UNIMPORTED",
        ),
        (
            "SwiftVersion",
            "error: Module compiled with Swift 5.10 cannot be imported by the Swift 6.0.2 compiler: /work/Vendor/Analytics.framework/Modules/Analytics.swiftmodule",
            "SwiftVersionIncompatible",
        ),
        (
            "ClangModuleCache",
            "fatal error: malformed or corrupted AST file: 'Unable to load module \"/tmp/DerivedData/ModuleCache.noindex/XYZ/Foundation.pcm\"'",
            "ClangModuleCacheCorrupt",
        ),
        (
            "MultipleCommandsProduce",
            "error: Multiple commands produce '/DerivedData/Build/Products/Debug-iphonesimulator/App.app/Info.plist'",
            "MultipleCommandsProduce",
        ),
        (
            "SandboxScript",
            "error: Sandbox: rsync(48219) deny(1) file-read-data /work/Pods/Target Support Files/Pods-App/Pods-App-resources.sh (ENABLE_USER_SCRIPT_SANDBOXING)",
            "SandboxBashScriptDenied",
        ),
        (
            "XcodeLicense",
            "xcode-select: error: tool 'xcodebuild' requires Xcode, but active developer directory '/Library/Developer/CommandLineTools' is a command line tools instance",
            "XcodeLicenseNotAccepted",
        ),
        (
            "CocoaPods",
            "error: /work/Pods/Target Support Files/Pods-Demo/Pods-Demo.debug.xcconfig: unable to open file (in target \"Demo\" in project \"Demo\")",
            "CocoaPodsNotInstalled",
        ),
        (
            "SwiftPM",
            "xcodebuild: error: Could not resolve package dependencies:\n  Package.resolved file is corrupted or out of sync",
            "SwiftPMResolutionFailed",
        ),
        (
            "SimTimeout",
            "xcrun simctl bootstatus failed: CoreSimulatorService connection invalid; Timed out waiting for simulator boot",
            "SimulatorBootStormOrTimeout",
        ),
        (
            "AmbiguousSign",
            "error: Apple Development: ambiguous (matches \"Apple Development: Alice (AAA)\" and \"Apple Development: Alice (BBB)\" in /tmp/xcloom-fixture/synthetic.keychain-db)",
            "CodeSignIdentityAmbiguous",
        ),
        (
            "DirectFallback",
            "{\"ok\": true, \"engine_fallback_reason\": \"target has custom Run Script phase\"}",
            "UnsupportedDirectEngineFallback",
        ),
    ];

    for (label, fixture, expected_id) in cases {
        let rep = explain_error_text(fixture, None);
        assert!(rep.matched, "case '{label}' must match");
        assert_eq!(
            rep.diagnoses[0].id, expected_id,
            "case '{label}' expected top id '{expected_id}', got {:?}",
            rep.diagnoses
        );
        let footer = render_explain_footer(&rep).expect("footer must be present");
        assert!(footer.starts_with("Hint: "));
        assert!(footer.contains(" -> "));
        assert!(!footer.contains('\n'), "footer must be strictly one line");

        let json = render_explain_json(&rep).unwrap();
        let parsed: ExplainReport = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, rep);
    }
}

#[test]
fn specific_error_ranks_above_generic_fallback_and_info_notes() {
    let mixed = "\
{\"engine_fallback_reason\": \"workspace contains CocoaPods aggregate target\"}
error: /work/Pods/Target Support Files/Pods-App/Pods-App.debug.xcconfig: unable to open file
App Store Guideline 2.5.2 residue gate rejected build: XCLOOM-252-DYLIB found hot-reload dylib
";
    let rep = explain_error_text(mixed, None);
    assert!(rep.matched);
    assert_eq!(rep.diagnoses.len(), 3);
    assert_eq!(rep.diagnoses[0].id, "XCLOOM-252-DYLIB");
    assert_eq!(rep.diagnoses[0].severity, ExplainSeverity::Error);
    assert_eq!(rep.diagnoses[1].id, "CocoaPodsNotInstalled");
    assert_eq!(rep.diagnoses[2].id, "UnsupportedDirectEngineFallback");
    assert_eq!(rep.diagnoses[2].severity, ExplainSeverity::Info);

    let human = render_explain_human(&rep);
    assert!(human.contains("1. [ERROR]"));
    assert!(human.contains("XCLOOM-252-DYLIB"));
    assert!(human.contains("3. [INFO]"));
}

#[cfg(unix)]
#[test]
fn apply_safe_fix_refuses_symlinks_and_cleans_repo_derived_data() {
    use std::os::unix::fs::symlink;

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let outside = td.path().join("outside");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let sentinel = outside.join("keep.txt");
    fs::write(&sentinel, b"do not delete").unwrap();

    // Symlink posing as repo/DerivedData
    let sym_dd = repo.join("DerivedData");
    symlink(&outside, &sym_dd).unwrap();
    let sym_fix = SafeAutoFix::RunXcloomCleanDerivedData {
        target_dirs: vec![sym_dd.clone()],
    };
    assert!(apply_safe_fix(&sym_fix, &repo).is_err());
    assert!(sentinel.exists());
    fs::remove_file(&sym_dd).unwrap();

    // Real repo-local DerivedData is cleaned safely
    fs::create_dir_all(repo.join("build/DerivedData/Build")).unwrap();
    fs::write(repo.join("build/DerivedData/Build/a.o"), b"obj").unwrap();
    let clean_fix = SafeAutoFix::RunXcloomCleanDerivedData {
        target_dirs: vec![repo.join("build/DerivedData")],
    };
    let res = apply_safe_fix(&clean_fix, &repo).unwrap();
    assert!(res.applied);
    assert!(!repo.join("build/DerivedData").exists());

    // Symlink posing as project.pbxproj refused
    let outside_pbx = outside.join("project.pbxproj");
    fs::write(&outside_pbx, "ENABLE_USER_SCRIPT_SANDBOXING = YES;\n").unwrap();
    let sym_proj = repo.join("Sym.xcodeproj");
    fs::create_dir_all(&sym_proj).unwrap();
    symlink(&outside_pbx, sym_proj.join("project.pbxproj")).unwrap();
    let pbx_fix = SafeAutoFix::DisableUserScriptSandboxingCheck {
        candidate_files: vec![sym_proj.join("project.pbxproj")],
        dry_run_only: false,
    };
    assert!(apply_safe_fix(&pbx_fix, &repo).is_err());
    assert_eq!(
        fs::read_to_string(&outside_pbx).unwrap(),
        "ENABLE_USER_SCRIPT_SANDBOXING = YES;\n"
    );
}

#[test]
fn apply_safe_fix_clears_confined_module_cache_and_refuses_escape() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let cache = repo.join("DerivedData/ModuleCache.noindex");
    fs::create_dir_all(&cache).unwrap();
    fs::write(cache.join("Foundation.pcm"), b"corrupt-ast").unwrap();

    let outside = td.path().join("outside/ModuleCache.noindex");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("keep.pcm"), b"keep").unwrap();

    let rep = explain_error_text(
        "fatal error: malformed or corrupted AST file: 'Foundation.pcm'",
        Some(&repo),
    );
    let fix = rep.diagnoses[0].auto_fix.clone().expect("auto_fix");
    let applied = apply_safe_fix(&fix, &repo).unwrap();
    assert!(applied.applied);
    assert!(!cache.exists());
    assert_eq!(applied.affected_paths.len(), 1);

    // Must REFUSE path outside repo_root (and outside DerivedData)
    let escape_fix = SafeAutoFix::ClearStaleModuleCache {
        target_dirs: vec![outside.clone()],
    };
    assert!(apply_safe_fix(&escape_fix, &repo).is_err());
    assert!(outside.join("keep.pcm").exists());

    // Must REFUSE non-ModuleCache leaf name even inside repo_root
    let src_dir = repo.join("Sources");
    fs::create_dir_all(&src_dir).unwrap();
    let bad_leaf = SafeAutoFix::ClearStaleModuleCache {
        target_dirs: vec![src_dir.clone()],
    };
    assert!(apply_safe_fix(&bad_leaf, &repo).is_err());
    assert!(src_dir.exists());
}

#[test]
fn apply_safe_fix_sandboxing_dry_run_preview_and_backup_patch() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let pbx = repo.join("Demo.xcodeproj/project.pbxproj");
    fs::create_dir_all(pbx.parent().unwrap()).unwrap();
    let original = "\
/* Begin XCBuildConfiguration section */
\t\t\t\tENABLE_USER_SCRIPT_SANDBOXING = YES;
\t\t\t\tPRODUCT_NAME = Demo;
";
    fs::write(&pbx, original).unwrap();

    let rep = explain_error_text(
        "Sandbox: rsync(123) deny(1) file-read-data /work/a.txt",
        Some(&repo),
    );
    let dry_fix = rep.diagnoses[0].auto_fix.clone().expect("auto_fix");
    // Default dry_run_only = true previews diff without mutating file
    let preview = apply_safe_fix(&dry_fix, &repo).unwrap();
    assert!(!preview.applied);
    assert!(preview.backup_path.is_none());
    assert!(preview.detail.contains("Dry-run patch preview"));
    assert!(preview
        .detail
        .contains("+ L2: ENABLE_USER_SCRIPT_SANDBOXING = NO;"));
    assert_eq!(fs::read_to_string(&pbx).unwrap(), original);

    // Explicit dry_run_only = false creates backup and patches in place
    let apply_fix = SafeAutoFix::DisableUserScriptSandboxingCheck {
        candidate_files: vec![pbx.clone()],
        dry_run_only: false,
    };
    let patched = apply_safe_fix(&apply_fix, &repo).unwrap();
    assert!(patched.applied);
    let backup = patched.backup_path.expect("backup_path created");
    assert_eq!(fs::read_to_string(&backup).unwrap(), original);
    let updated = fs::read_to_string(&pbx).unwrap();
    assert!(updated.contains("ENABLE_USER_SCRIPT_SANDBOXING = NO;"));
    assert!(!updated.contains("ENABLE_USER_SCRIPT_SANDBOXING = YES;"));

    // Must refuse arbitrary non-pbxproj/non-xcconfig file
    let readme = repo.join("README.md");
    fs::write(&readme, "ENABLE_USER_SCRIPT_SANDBOXING = YES").unwrap();
    let bad_file_fix = SafeAutoFix::DisableUserScriptSandboxingCheck {
        candidate_files: vec![readme.clone()],
        dry_run_only: false,
    };
    assert!(apply_safe_fix(&bad_file_fix, &repo).is_err());
    assert_eq!(
        fs::read_to_string(&readme).unwrap(),
        "ENABLE_USER_SCRIPT_SANDBOXING = YES"
    );
}

#[test]
fn apply_safe_fix_guidance_helpers_inspect_without_mutating() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("Podfile"), "platform :ios, '17.0'\n").unwrap();
    fs::write(repo.join("Gemfile"), "gem 'cocoapods'\n").unwrap();
    fs::write(
        repo.join("Package.resolved"),
        "{\"version\": 2, \"pins\": []}",
    )
    .unwrap();

    let pod_rep = explain_error_text(
        "Pods/Target Support Files/Pods-App/Pods-App.debug.xcconfig: unable to open file",
        Some(&repo),
    );
    let pod_res = apply_safe_fix(pod_rep.diagnoses[0].auto_fix.as_ref().unwrap(), &repo).unwrap();
    assert!(!pod_res.applied);
    assert!(pod_res.detail.contains("bundle exec pod install"));

    let spm_rep = explain_error_text(
        "xcodebuild: error: Could not resolve package dependencies",
        Some(&repo),
    );
    let spm_res = apply_safe_fix(spm_rep.diagnoses[0].auto_fix.as_ref().unwrap(), &repo).unwrap();
    assert!(!spm_res.applied);
    assert!(spm_res.detail.contains("valid JSON"));
}

#[test]
fn env_dump_enable_user_script_sandboxing_does_not_false_positive_while_real_denial_matches() {
    let env_dump = "\
PhaseScriptExecution Run\\ Script /DerivedData/Build/Intermediates.noindex/Script.sh
export ENABLE_USER_SCRIPT_SANDBOXING=YES
export ENABLE_USER_SCRIPT_SANDBOXING\\=YES
export ARCHS=arm64
/work/App/View.swift:42:10: error: cannot find 'missingSymbol' in scope
** BUILD FAILED **
";
    let rep = explain_error_text(env_dump, None);
    assert!(
        !rep.diagnoses
            .iter()
            .any(|d| d.id == "SandboxBashScriptDenied"),
        "xcodebuild env dump with ENABLE_USER_SCRIPT_SANDBOXING must NOT match SandboxBashScriptDenied: {:?}",
        rep.diagnoses
    );

    let real_denial = "error: Sandbox: rsync(48219) deny(1) file-read-data /work/Pods/script.sh";
    let rep2 = explain_error_text(real_denial, None);
    assert!(rep2.matched);
    assert_eq!(rep2.diagnoses[0].id, "SandboxBashScriptDenied");
}

#[test]
fn project_marker_gate_refuses_non_repo_dirs_and_stores_backups_under_xcloom_backups() {
    let td = tempfile::tempdir().unwrap();
    let non_repo = td.path().join("fake-xcode-dir");
    fs::create_dir_all(non_repo.join("DerivedData/App-123")).unwrap();
    fs::write(non_repo.join("DerivedData/App-123/a.o"), b"keep").unwrap();

    // Refuses DerivedData cleanup when directory has no project marker (.git/Package.swift/*.xcodeproj)
    let clean_fix = SafeAutoFix::RunXcloomCleanDerivedData {
        target_dirs: vec![non_repo.join("DerivedData")],
    };
    let err = apply_safe_fix(&clean_fix, &non_repo).unwrap_err();
    assert!(
        err.to_string().contains("project marker"),
        "expected project marker refusal, got: {err:#}"
    );
    assert!(non_repo.join("DerivedData/App-123/a.o").is_file());

    // Refuses .xcconfig mutation without a project marker too
    let stray_xcconfig = non_repo.join("Config.xcconfig");
    fs::write(&stray_xcconfig, "ENABLE_USER_SCRIPT_SANDBOXING = YES\n").unwrap();
    let xcconfig_fix = SafeAutoFix::DisableUserScriptSandboxingCheck {
        candidate_files: vec![stray_xcconfig.clone()],
        dry_run_only: false,
    };
    assert!(apply_safe_fix(&xcconfig_fix, &non_repo).is_err());
    assert_eq!(
        fs::read_to_string(&stray_xcconfig).unwrap(),
        "ENABLE_USER_SCRIPT_SANDBOXING = YES\n"
    );

    // With a valid project marker, backup lands under `<repo_root>/.xcloom/backups/`, NEVER inside `.xcodeproj/`!
    let repo = td.path().join("valid-repo");
    let xcodeproj = repo.join("Demo.xcodeproj");
    let pbx = xcodeproj.join("project.pbxproj");
    fs::create_dir_all(&xcodeproj).unwrap();
    fs::write(&pbx, "\tENABLE_USER_SCRIPT_SANDBOXING = YES;\n").unwrap();

    let pbx_fix = SafeAutoFix::DisableUserScriptSandboxingCheck {
        candidate_files: vec![pbx.clone()],
        dry_run_only: false,
    };
    let res = apply_safe_fix(&pbx_fix, &repo).unwrap();
    assert!(res.applied);
    let backup = res.backup_path.expect("backup_path");
    let canon_repo = fs::canonicalize(&repo).unwrap();
    assert!(
        backup.starts_with(canon_repo.join(".xcloom").join("backups")),
        "backup must live under <repo_root>/.xcloom/backups/, got {}",
        backup.display()
    );
    // Ensure zero backup files were created inside Demo.xcodeproj/
    let xcodeproj_entries: Vec<_> = fs::read_dir(&xcodeproj)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(xcodeproj_entries, vec!["project.pbxproj".to_string()]);
}

#[test]
fn every_catalog_rule_matches_its_own_example_and_uses_lowercase_needles() {
    let mut ids = HashSet::new();
    for rule in catalog::all_rules() {
        assert!(ids.insert(rule.id), "duplicate catalog id {}", rule.id);
        for group in rule.any_of {
            assert!(!group.is_empty(), "{}: empty needle group", rule.id);
            for needle in *group {
                assert_eq!(
                    *needle,
                    needle.to_ascii_lowercase(),
                    "{}: needles must be lower case",
                    rule.id
                );
            }
        }
        assert!(!rule.commands.is_empty(), "{}: no fix command", rule.id);
        let rep = explain_error_text(rule.example, None);
        let expected = rule.reported_id(rule.example);
        assert!(
            rep.diagnoses.iter().any(|d| d.id == expected),
            "{}: example did not produce id {expected}: {:?}",
            rule.id,
            rep.diagnoses
        );
    }
}

#[test]
fn already_booted_simulator_is_not_reported_as_boot_timeout() {
    let line = "An error was encountered processing the command (domain=com.apple.CoreSimulator.SimError, code=405): Unable to boot device in current state: Booted";
    let rep = explain_error_text(line, None);
    assert_eq!(rep.diagnoses.len(), 1, "{:?}", rep.diagnoses);
    assert_eq!(rep.diagnoses[0].id, "SimulatorAlreadyBooted");
    assert_eq!(rep.diagnoses[0].severity, ExplainSeverity::Warning);

    // A real boot timeout still matches the timeout entry.
    let timeout = explain_error_text("Timed out waiting for simulator to boot", None);
    assert_eq!(timeout.diagnoses[0].id, "SimulatorBootStormOrTimeout");
}

#[test]
fn signing_provisioning_module_and_purpose_string_errors_match() {
    let cases = [
        (
            "error: Signing for \"App\" requires a development team. Select a development team in the Signing & Capabilities editor.",
            "SigningRequiresDevelopmentTeam",
        ),
        (
            "error: No profiles for 'com.example.app' were found: Xcode couldn't find any iOS App Development provisioning profiles matching 'com.example.app'.",
            "NoMatchingProvisioningProfile",
        ),
        ("error: No such module 'SomePackage'", "SwiftModuleNotFound"),
        ("ITMS-90683: Missing purpose string in Info.plist", "ITMS-90683"),
        (
            "[ERROR] ITMS-90683: Missing purpose string in 'App.app' Info.plist: code in the bundle requests camera access through AVCaptureDevice, but Info.plist has no NSCameraUsageDescription.",
            "ITMS-90683",
        ),
        ("ERROR ITMS-90022: \"Missing required icon file.\"", "ITMS-90022"),
        ("ITMS-90086: executable 'App' lacks required arm64 slice", "ITMS-90086"),
    ];
    for (line, id) in cases {
        let rep = explain_error_text(line, None);
        assert!(rep.matched, "no match for {line}");
        assert_eq!(rep.diagnoses[0].id, id, "{line}: {:?}", rep.diagnoses);
        assert!(!rep.diagnoses[0].suggested_commands.is_empty());
    }
}

#[test]
fn tls_certificate_expiry_is_not_a_signing_certificate_error() {
    let rep = explain_error_text(
        "fatal: unable to access 'https://example.com/pkg.git/': SSL certificate problem: certificate has expired",
        None,
    );
    assert!(
        !rep.diagnoses
            .iter()
            .any(|d| d.id == "CertificateOrProfileExpired"),
        "{:?}",
        rep.diagnoses
    );
}

#[test]
fn unmatched_swift_type_error_states_catalog_scope() {
    let rep = explain_error_text(
        "/work/App/View.swift:10:5: error: cannot convert value of type 'Int' to expected argument type 'String'",
        None,
    );
    assert!(!rep.matched);
    let human = render_explain_human(&rep);
    assert!(
        human.contains("No catalog entry matched the 1 error(s)"),
        "{human}"
    );
    assert!(human.contains("does not explain ordinary Swift"), "{human}");
}

#[test]
fn ordinary_swift_compiler_error_sets_scope_note_in_report_and_human_output() {
    let rep = explain_error_text(
        "error: cannot convert value of type 'Int' to expected argument type 'String'",
        None,
    );
    assert!(!rep.matched);
    assert!(rep.diagnoses.is_empty());
    assert_eq!(rep.raw_error_count, 1);
    let note = rep
        .note
        .as_deref()
        .expect("unmatched report must set scope note");
    assert!(
        note.contains("ordinary Swift or Objective-C compile errors"),
        "{note}"
    );
    let human = render_explain_human(&rep);
    assert!(human.contains(note), "{human}");
}

#[test]
fn signing_entries_suggest_the_profile_type_the_error_names() {
    let provision = |line: &str| -> Vec<String> {
        explain_error_text(line, None)
            .diagnoses
            .iter()
            .flat_map(|d| d.suggested_commands.clone())
            .filter(|c| c.starts_with("xcloom provision"))
            .collect()
    };
    for (line, want) in [
        ("error: No signing certificate \"iOS Distribution\" found: No \"iOS Distribution\" signing certificate matching team ID \"ABCDE12345\" with a private key was found.", "ios-app-store"),
        ("error: No profiles for 'com.example.app' were found: Xcode couldn't find any iOS App Store provisioning profiles matching 'com.example.app'.", "ios-app-store"),
        ("error: No profiles for 'com.example.app' were found: Xcode couldn't find any iOS Ad Hoc provisioning profiles matching 'com.example.app'.", "ios-app-adhoc"),
        ("error: No signing certificate \"iOS Development\" found: No \"iOS Development\" signing certificate matching team ID \"ABCDE12345\" with a private key was found.", "ios-app-development"),
        ("error: No signing certificate \"Developer ID Application\" found", "mac-app-direct"),
    ] {
        let cmds = provision(line);
        assert!(!cmds.is_empty(), "{line}");
        for c in &cmds {
            assert!(!c.contains("<PROFILE_TYPE>"), "{c}");
            assert!(c.contains(&format!("--profile-type {want}")), "{line}: {c}");
        }
    }
}

#[test]
fn missing_local_package_path_replaces_generic_swiftpm_advice() {
    let log = "xcodebuild: error: Could not resolve package dependencies:\n  the package at '/work/packages/Widgets' cannot be accessed (/work/packages/Widgets doesn't exist in file system)";
    let rep = explain_error_text(log, None);
    let ids: Vec<&str> = rep.diagnoses.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(ids, ["SwiftPMLocalPackageMissing"], "{ids:?}");
    let d = &rep.diagnoses[0];
    assert!(
        d.root_cause.contains("/work/packages/Widgets"),
        "{}",
        d.root_cause
    );
    assert!(!d
        .suggested_commands
        .iter()
        .any(|c| c.contains("swiftpm_cache")));

    // Without a missing path the generic rule still answers.
    let rep = explain_error_text(
        "xcodebuild: error: Could not resolve package dependencies:\n  Package.resolved file is corrupted or out of sync",
        None,
    );
    assert_eq!(rep.diagnoses[0].id, "SwiftPMResolutionFailed");
}

#[test]
fn simulator_security_policy_launch_failure_is_explained() {
    let rep = explain_error_text("Security policy issue", None);
    assert_eq!(rep.diagnoses[0].id, "SimulatorLaunchSignatureRejected");
    assert!(rep.diagnoses[0].root_cause.contains("Team ID"));
}

#[test]
fn every_catalog_id_is_listed_in_the_skill_reference() {
    let doc_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../skills/xcloom/references/build-and-cluster.md");
    let doc = fs::read_to_string(&doc_path).expect("read build-and-cluster.md");
    for rule in catalog::all_rules() {
        assert!(
            doc.contains(&format!("`{}`", rule.id)),
            "catalog id {} is not listed in {}",
            rule.id,
            doc_path.display()
        );
    }
}

const PREFLIGHT_SIMULATOR_APP: &str = "\
xcloom preflight [FAIL]: /tmp/Demo.app (com.example.demo v1.0.0 #1, method=app-store) - 15 checks passed
  [ERROR] ITMS-90208: executable 'Demo' slice 'arm64' LC_BUILD_VERSION targets simulator platform 'ios-simulator'
  [ERROR] ITMS-90035: ad-hoc signature (no signing certificate): devices and App Store Connect accept only code signed with an Apple Development or Apple Distribution certificate
  [ERROR] ITMS-90174: no embedded.mobileprovision: device builds must embed a provisioning profile that covers the bundle ID
  [ERROR] ITMS-90046: signature entitlements lack `application-identifier`; sign with the entitlements of a provisioning profile for this bundle ID
  [ERROR] ITMS-90045: App Store bundle lacks ASN.1 DER entitlements slot (0xfade7172)
  [ERROR] ITMS-90047: iOS App Store / TestFlight bundle is missing `beta-reports-active = true` entitlement
xcloom preflight failed with 6 error(s)
";

#[test]
fn preflight_output_keeps_every_itms_code_and_counts_its_errors() {
    let rep = explain_error_text(PREFLIGHT_SIMULATOR_APP, None);
    let ids: Vec<&str> = rep.diagnoses.iter().map(|d| d.id.as_str()).collect();
    for code in [
        "ITMS-90208",
        "ITMS-90035",
        "ITMS-90174",
        "ITMS-90046",
        "ITMS-90045",
        "ITMS-90047",
    ] {
        assert!(ids.contains(&code), "{code} missing from {ids:?}");
    }
    assert_eq!(rep.raw_error_count, 6);
    let sim = rep.diagnoses.iter().find(|d| d.id == "ITMS-90208").unwrap();
    assert!(
        sim.root_cause.contains("iOS Simulator"),
        "{}",
        sim.root_cause
    );
    assert!(
        !sim.root_cause.contains("MinimumOSVersion"),
        "{}",
        sim.root_cause
    );
    assert!(sim.suggested_commands.iter().all(|c| !c.contains("lipo")));
    let der = rep.diagnoses.iter().find(|d| d.id == "ITMS-90045").unwrap();
    assert!(der.root_cause.contains("0xfade7172"), "{}", der.root_cause);
    let beta = rep.diagnoses.iter().find(|d| d.id == "ITMS-90047").unwrap();
    assert!(beta.root_cause.contains("beta-reports-active"));
}

#[test]
fn xcloom_compiler_summary_counts_each_located_error_once() {
    let text = "\
[FAIL] local_direct in 7.8s
  [ERROR] App/Sources/Tokens.swift:117:24: cannot convert value of type 'String' to specified type 'Int'
    117 | let brokenValue: Int = \"not an int\"
  [ERROR] App/Sources/Tokens.swift:118:22: cannot find 'undefinedSymbolXYZ' in scope
error: swiftc (App) failed (exit 1)
";
    let rep = explain_error_text(text, None);
    assert_eq!(rep.raw_error_count, 2);
    assert!(render_explain_human(&rep).contains("the 2 error(s)"));

    let raw = "\
/w/App/A.swift:3:5: error: cannot find 'x' in scope
/w/App/A.swift:9:1: error: expected '}' in struct
  [ERROR] /w/App/A.swift:3:5: cannot find 'x' in scope
error: swiftc (App) failed (exit 1)
";
    assert_eq!(explain_error_text(raw, None).raw_error_count, 2);
}

#[test]
fn simctl_launch_failures_are_explained() {
    for text in [
        "An error was encountered processing the command (domain=NSPOSIXErrorDomain, code=3):\nSimulator device failed to launch com.example.demo.\nNo such process",
        "An error was encountered processing the command (domain=FBSOpenApplicationServiceErrorDomain, code=4):\nSimulator device failed to launch com.example.demo.",
    ] {
        let rep = explain_error_text(text, None);
        assert_eq!(rep.diagnoses[0].id, "SimulatorAppLaunchFailed", "{text}");
    }
}

#[test]
fn own_confine_root_error_is_explained() {
    let rep = explain_error_text(
        "xcloom: XCLocalSwiftPackageReference '/w/apps/a/ios/../../../packages/Core' resolves outside source_root '/w/apps/a/ios'",
        None,
    );
    assert_eq!(rep.diagnoses[0].id, "LocalPackageOutsideSourceRoot");
    assert!(rep.diagnoses[0]
        .suggested_commands
        .iter()
        .any(|c| c.contains("--workspace-root")));
}

#[test]
fn xcloom_own_errors_simctl_shutdown_and_unsigned_code_are_explained() {
    let cases = [
        (
            "xcloom: error [runtime_error]: executing initial test pass: leasing an iOS Simulator for `xcodebuild test` (B34B063E-75F2-4260-A9FE-34CB47BEE577): simulator boot-gate lock '/Users/me/.cache/xcloom/sim-leases/.boot-gate.lock' is busy",
            "SimulatorBootGateBusy",
            1,
        ),
        (
            "xcloom (local): warning: XCLOOM-XCODEGEN-STALE: project.yml changed after the .xcodeproj was generated; this build reads the old project.",
            "XCLOOM-XCODEGEN-STALE",
            0,
        ),
        (
            "An error was encountered processing the command (domain=com.apple.CoreSimulator.SimError, code=405):\nUnable to lookup in current state: Shutdown",
            "SimulatorNotBooted",
            0,
        ),
        (
            "/tmp/App.app: code object is not signed at all",
            "CodeObjectNotSigned",
            0,
        ),
    ];
    for (text, id, errors) in cases {
        let rep = explain_error_text(text, None);
        assert_eq!(
            rep.diagnoses.first().map(|d| d.id.as_str()),
            Some(id),
            "{text}"
        );
        assert_eq!(rep.raw_error_count, errors, "{text}");
    }
}

#[test]
fn error_lines_without_a_location_are_counted() {
    // The Direct Engine reports `file:line: message` under XCLoom's own error line; that line is
    // an error even though no catalog entry covers Swift type errors.
    let raw = "xcloom: error [build_failed]: swiftc (App) failed (exit 1):\n  App/Sources/App.swift:158: cannot convert value of type 'String' to specified type 'Int'\n";
    let rep = explain_error_text(raw, None);
    assert!(!rep.matched);
    assert_eq!(rep.raw_error_count, 1);
    assert!(render_explain_human(&rep).contains("the 1 error(s)"));
    let raw = "xcodebuild: error: Unable to find a destination\nerror: no such module 'Foo'\n";
    assert_eq!(explain_error_text(raw, None).raw_error_count, 2);
}

#[test]
fn keychain_unimported_advice_follows_the_message_not_guesses() {
    let archive = "xcloom: XCLOOM-SIGN-KEYCHAIN-UNIMPORTED: no signing credentials for team 'TEAMX00001' are in XCLoom's store, and the macOS Keychain has no Apple Distribution identity for it ('Apple Development: A (TEAMX00001)' is a development identity and cannot sign this build). Create the Apple Distribution certificate for the team in Xcode (Settings > Accounts > Manage Certificates), then run `xcloom sign import-keychain --team-id TEAMX00001 --include-distribution` in an interactive terminal.";
    let d = &explain_error_text(archive, None).diagnoses[0];
    assert_eq!(d.id, "XCLOOM-SIGN-KEYCHAIN-UNIMPORTED");
    assert_eq!(d.title, "Distribution Identity Missing");
    assert!(!d.root_cause.contains("locked"), "{}", d.root_cause);
    assert_eq!(
        d.suggested_commands,
        vec![
            "xcloom sign import-keychain --team-id TEAMX00001 --include-distribution".to_string(),
            "xcloom sign list-keychain".to_string(),
        ]
    );

    let build = "xcloom: XCLOOM-SIGN-KEYCHAIN-UNIMPORTED: no signing credentials for team 'TEAMX00001' are in XCLoom's store; the macOS Keychain holds 'Apple Development: A (TEAMX00001)', which XCLoom has not imported. Run `xcloom sign import-keychain --team-id TEAMX00001` once in an interactive terminal (XCLoom never reads Keychain private keys in a non-interactive run). A simulator build needs no signing: pass `--platform ios-simulator`.";
    let d = &explain_error_text(build, None).diagnoses[0];
    assert_eq!(d.title, "Signing Identity Not Imported");
    assert_eq!(
        d.suggested_commands.last().map(String::as_str),
        Some("xcloom build --platform ios-simulator")
    );

    // A codesign failure is a different signal: the Keychain refused access.
    let locked = "codesign failed with errSecInternalComponent";
    let d = &explain_error_text(locked, None).diagnoses[0];
    assert!(d.root_cause.contains("locked"), "{}", d.root_cause);
}

#[test]
fn cold_start_failures_from_a_fresh_mac_are_explained() {
    let cases = [
        (
            "xcrun: error: unable to find utility \"simctl\", not a developer tool or in PATH",
            "CommandLineToolsSelected",
        ),
        (
            "DEVELOPER_DIR '/Library/Developer/CommandLineTools' selects only the Command Line Tools; xcodebuild, simctl, and the iOS SDKs need a full Xcode",
            "CommandLineToolsSelected",
        ),
        (
            "no available simulators installed in Xcode; install a simulator runtime with `xcodebuild -downloadPlatform iOS`",
            "SimulatorRuntimeMissing",
        ),
        (
            "invalid peer certificate: UnknownIssuer",
            "TlsCertificateUntrusted",
        ),
        (
            "client error (Connect): tcp connect error: Connection refused (os error 61)",
            "ServerConnectionRefused",
        ),
        (
            "Failed to clone repository https://github.com/pointfreeco/swift-case-paths: Could not resolve host: github.com",
            "SwiftPMNetworkUnavailable",
        ),
    ];
    for (line, id) in cases {
        let rep = explain_error_text(line, None);
        assert!(rep.matched, "no match for {line}");
        assert_eq!(rep.diagnoses[0].id, id, "{line}: {:?}", rep.diagnoses);
    }
    // A remote CAS push warning that ends in "connection refused" keeps its own entry.
    let push_warn = explain_error_text(
        "XCLOOM-DIRECT-CAS-PUSH-WARN: remote direct-CAS push to https://cache.example.com failed (local build succeeded): connection refused",
        None,
    );
    assert!(!push_warn
        .diagnoses
        .iter()
        .any(|d| d.id == "ServerConnectionRefused"));
}

#[test]
fn no_affected_tests_code_and_messages_are_explained_with_allow_empty_hint() {
    for sample in [
        "xcloom: error [no_affected_tests]: No affected tests selected.",
        r#"{"ok": false, "error": {"code": "no_affected_tests"}}"#,
        "No affected tests selected. Pass --allow-empty to exit 0 on non-code changes, or remove affected selection to run the full suite.",
        "No affected test target belongs to this run. Check affected_tests.not_in_scheme.",
        "No affected test matched the requested filters. Check the filters or run without affected selection.",
    ] {
        let rep = explain_error_text(sample, None);
        assert!(rep.matched, "expected catalog match for: {sample}");
        let top = &rep.diagnoses[0];
        assert_eq!(top.id, "no_affected_tests", "sample: {sample}");
        assert!(
            top.suggested_commands
                .iter()
                .any(|c| c.contains("--allow-empty")),
            "expected --allow-empty suggestion for {sample}: {:?}",
            top.suggested_commands
        );
    }
}

/// The one-pass index must report, for every rule, the same first matching line as checking each
/// rule's needle groups with `str::contains` line by line.
fn assert_index_matches_reference(lower_lines: &[String]) {
    let reference: Vec<(&str, usize)> = catalog::all_rules()
        .filter_map(|rule| {
            let idx = lower_lines.iter().position(|l| rule.matches(l))?;
            Some((rule.id, idx))
        })
        .collect();
    let indexed: Vec<(&str, usize)> = catalog::all_rules()
        .zip(
            needle_index::explain_rules()
                .matching_lines(lower_lines)
                .split_off(line_rules::LineRule::ALL.len()),
        )
        .filter_map(|(rule, lines)| Some((rule.id, *lines.first()?)))
        .collect();
    assert_eq!(indexed, reference, "lines: {lower_lines:?}");
}

#[test]
fn catalog_index_agrees_with_per_needle_contains() {
    let needles: Vec<&str> = catalog::all_rules()
        .flat_map(|r| r.any_of.iter().flat_map(|g| g.iter().copied()))
        .collect();
    // Every example, alone, padded, and run together with its neighbour; then every needle alone,
    // cut short by one byte, and doubled so the second copy starts inside the first.
    let examples: Vec<String> = catalog::all_rules()
        .map(|r| r.example.to_ascii_lowercase())
        .collect();
    let mut lines: Vec<String> = Vec::new();
    for (i, ex) in examples.iter().enumerate() {
        lines.push(ex.clone());
        lines.push(format!("xx {ex} yy"));
        lines.push(format!("{ex}{}", examples[(i + 1) % examples.len()]));
    }
    for n in &needles {
        lines.push((*n).to_string());
        lines.push(n[..n.len() - 1].to_string());
        lines.push(format!("{n}{n}"));
    }
    assert_index_matches_reference(&lines);
    for chunk in lines.chunks(7) {
        assert_index_matches_reference(chunk);
    }
    assert_index_matches_reference(&[]);
    assert_index_matches_reference(&[String::new(), "a".into()]);
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig {
        cases: 48,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..proptest::prelude::ProptestConfig::default()
    })]

    #[test]
    fn catalog_index_agrees_with_reference_on_needle_fragments(
        picks in proptest::collection::vec(
            proptest::collection::vec((0usize..1024, 0usize..64, 0usize..64, "[a-z :\\[\\]\"-]{0,3}"), 0..6),
            0..8,
        )
    ) {
        let needles: Vec<&str> = catalog::all_rules()
            .flat_map(|r| r.any_of.iter().flat_map(|g| g.iter().copied()))
            .collect();
        // Lines stitched from needle slices and short separators, so partial, overlapping and
        // complete needles all occur.
        let lines: Vec<String> = picks
            .iter()
            .map(|parts| {
                parts
                    .iter()
                    .map(|(n, a, b, sep)| {
                        // Half the picks keep the whole needle; the rest cut it at both ends.
                        let needle = needles[n % needles.len()];
                        let len = needle.len();
                        let start = if *a < 32 { 0 } else { a % (len + 1) };
                        let end = if *b < 32 { len } else { start + b % (len - start + 1) };
                        let piece = needle.get(start..end).unwrap_or(needle);
                        format!("{piece}{sep}")
                    })
                    .collect()
            })
            .collect();
        assert_index_matches_reference(&lines);
    }
}
