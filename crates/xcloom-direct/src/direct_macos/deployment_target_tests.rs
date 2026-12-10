//! Deployment targets of XcodeGen (`project.yml`) targets: which build setting each platform
//! reads, XcodeGen's precedence between `options.deploymentTarget`, target `deploymentTarget`,
//! `settings` and `.xcconfig` files, and the minimum OS the built app's Info.plist carries.

use super::tests::synthetic_test_toolchain;
use super::*;
use crate::pbxproj_build::build_resolved_app_info_plist_with_manifest;
use crate::xcodegen::parse_xcodegen_str;
use std::fs;
use std::path::Path;
use xcloom_core::config::ApplePlatform;

fn parse_yml(root: &Path, yml: &str) -> crate::pbxproj_build::PbxProject {
    parse_xcodegen_str(yml, root, &root.join("project.yml"), "Debug", None).expect("parse")
}

fn target<'a>(
    proj: &'a crate::pbxproj_build::PbxProject,
    name: &str,
) -> &'a crate::pbxproj_build::ResolvedPbxTarget {
    proj.targets
        .iter()
        .find(|t| t.name == name)
        .unwrap_or_else(|| panic!("target {name}"))
}

/// A toolchain for the macOS 27.2 SDK, whose default deployment target is the SDK version.
fn macos_27_2_toolchain(root: &Path) -> MacosDirectToolchain {
    let mut tc = synthetic_test_toolchain(root, None);
    tc.platform = ApplePlatform::MacOs;
    tc.sdk_version = "27.2".into();
    tc.sdk_manifest.platform = "macosx".into();
    tc.sdk_manifest.canonical_name = "macosx27.2".into();
    tc.sdk_manifest.sdk_version = "27.2".into();
    tc.sdk_manifest.default_deployment_target = "27.2".into();
    tc.sdk_manifest.build_version_platform_id = 1;
    tc
}

#[test]
fn each_xcodegen_platform_reads_its_own_deployment_target_setting() {
    let td = tempfile::tempdir().unwrap();
    let cases = [
        ("iOS", "IPHONEOS_DEPLOYMENT_TARGET", "16.4"),
        ("macOS", "MACOSX_DEPLOYMENT_TARGET", "14.0"),
        ("tvOS", "TVOS_DEPLOYMENT_TARGET", "17.1"),
        ("watchOS", "WATCHOS_DEPLOYMENT_TARGET", "10.2"),
        ("visionOS", "XROS_DEPLOYMENT_TARGET", "2.0"),
    ];
    let mut yml = String::from("name: Multi\noptions:\n  deploymentTarget:\n");
    for (platform, _, version) in cases {
        yml.push_str(&format!("    {platform}: \"{version}\"\n"));
    }
    yml.push_str("targets:\n");
    for (platform, _, _) in cases {
        yml.push_str(&format!(
            "  App{platform}:\n    type: application\n    platform: {platform}\n"
        ));
    }
    let proj = parse_yml(td.path(), &yml);
    for (platform, key, version) in cases {
        let t = target(&proj, &format!("App{platform}"));
        assert_eq!(
            t.build_settings.get(key).map(String::as_str),
            Some(version),
            "{platform}: {key}"
        );
        assert_eq!(
            t.explicit_deployment_target.as_deref(),
            Some(version),
            "{platform}: explicit_deployment_target is the target's own platform"
        );
        assert_eq!(t.deployment_target, version, "{platform}");
    }
}

#[test]
fn a_target_never_takes_another_platforms_deployment_target() {
    // Before the fix a macOS target read `options.deploymentTarget.iOS` (or any listed value)
    // into IPHONEOS_DEPLOYMENT_TARGET and left MACOSX_DEPLOYMENT_TARGET unset.
    let td = tempfile::tempdir().unwrap();
    let proj = parse_yml(
        td.path(),
        "name: Mac\noptions:\n  deploymentTarget:\n    iOS: \"17.0\"\ntargets:\n  Mac:\n    type: application\n    platform: macOS\n",
    );
    let t = target(&proj, "Mac");
    assert_eq!(t.explicit_deployment_target, None);
    assert_eq!(t.deployment_target, "");
    assert!(!t.build_settings.contains_key("MACOSX_DEPLOYMENT_TARGET"));

    // A per-platform map on the target is read for the target's platform only.
    let proj = parse_yml(
        td.path(),
        "name: Mac\ntargets:\n  Mac:\n    type: application\n    platform: macOS\n    deploymentTarget:\n      iOS: \"17.0\"\n",
    );
    assert_eq!(target(&proj, "Mac").explicit_deployment_target, None);

    // An iOS target with no deployment target anywhere no longer gets an invented 17.0.
    let proj = parse_yml(
        td.path(),
        "name: Phone\ntargets:\n  Phone:\n    type: application\n    platform: iOS\n",
    );
    let t = target(&proj, "Phone");
    assert_eq!(t.explicit_deployment_target, None);
    assert!(!t.build_settings.contains_key("IPHONEOS_DEPLOYMENT_TARGET"));
}

#[test]
fn xcodegen_deployment_target_precedence_matches_the_generated_project() {
    // Xcode reads target settings > target .xcconfig > project settings > project .xcconfig.
    // XcodeGen writes `options.deploymentTarget` into the project settings and the target's
    // `deploymentTarget` into the target settings, each left out when an .xcconfig of that
    // target or project sets the key; `settings:` are merged over both.
    struct Case {
        name: &'static str,
        options: Option<&'static str>,
        project_settings: Option<&'static str>,
        project_xcconfig: Option<&'static str>,
        target_dt: Option<&'static str>,
        target_xcconfig: Option<&'static str>,
        target_settings: Option<&'static str>,
        want: Option<&'static str>,
    }
    let base = Case {
        name: "",
        options: None,
        project_settings: None,
        project_xcconfig: None,
        target_dt: None,
        target_xcconfig: None,
        target_settings: None,
        want: None,
    };
    let cases = [
        Case {
            name: "options only",
            options: Some("14.0"),
            want: Some("14.0"),
            ..base
        },
        Case {
            name: "target deploymentTarget beats options",
            options: Some("14.0"),
            target_dt: Some("13.0"),
            want: Some("13.0"),
            ..base
        },
        Case {
            name: "project settings beat options",
            options: Some("14.0"),
            project_settings: Some("12.0"),
            want: Some("12.0"),
            ..base
        },
        Case {
            name: "target deploymentTarget beats project settings",
            project_settings: Some("12.0"),
            target_dt: Some("13.0"),
            want: Some("13.0"),
            ..base
        },
        Case {
            name: "project xcconfig drops options",
            options: Some("14.0"),
            project_xcconfig: Some("10.15"),
            want: Some("10.15"),
            ..base
        },
        Case {
            name: "target xcconfig drops target deploymentTarget",
            options: Some("14.0"),
            target_dt: Some("13.0"),
            target_xcconfig: Some("11.0"),
            want: Some("11.0"),
            ..base
        },
        Case {
            name: "project xcconfig drops target deploymentTarget",
            target_dt: Some("13.0"),
            project_xcconfig: Some("10.15"),
            want: Some("10.15"),
            ..base
        },
        Case {
            name: "target settings beat everything",
            options: Some("14.0"),
            project_settings: Some("12.0"),
            target_dt: Some("13.0"),
            target_xcconfig: Some("11.0"),
            target_settings: Some("15.0"),
            want: Some("15.0"),
            ..base
        },
        Case {
            name: "nothing set",
            want: None,
            ..base
        },
    ];
    for c in cases {
        let td = tempfile::tempdir().unwrap();
        let root = td.path();
        let mut yml = String::from("name: Prec\n");
        if let Some(v) = c.options {
            yml.push_str(&format!(
                "options:\n  deploymentTarget:\n    macOS: \"{v}\"\n"
            ));
        }
        if let Some(v) = c.project_xcconfig {
            fs::write(
                root.join("Project.xcconfig"),
                format!("MACOSX_DEPLOYMENT_TARGET = {v}\n"),
            )
            .unwrap();
            yml.push_str("configFiles:\n  Debug: Project.xcconfig\n");
        }
        if let Some(v) = c.project_settings {
            yml.push_str(&format!(
                "settings:\n  base:\n    MACOSX_DEPLOYMENT_TARGET: \"{v}\"\n"
            ));
        }
        yml.push_str("targets:\n  Mac:\n    type: application\n    platform: macOS\n");
        if let Some(v) = c.target_dt {
            yml.push_str(&format!("    deploymentTarget: \"{v}\"\n"));
        }
        if let Some(v) = c.target_xcconfig {
            fs::write(
                root.join("Target.xcconfig"),
                format!("MACOSX_DEPLOYMENT_TARGET = {v}\n"),
            )
            .unwrap();
            yml.push_str("    configFiles:\n      Debug: Target.xcconfig\n");
        }
        if let Some(v) = c.target_settings {
            yml.push_str(&format!(
                "    settings:\n      base:\n        MACOSX_DEPLOYMENT_TARGET: \"{v}\"\n"
            ));
        }
        let proj = parse_yml(root, &yml);
        let t = target(&proj, "Mac");
        assert_eq!(
            t.explicit_deployment_target.as_deref(),
            c.want,
            "{}:\n{yml}",
            c.name
        );
        assert_eq!(
            t.build_settings
                .get("MACOSX_DEPLOYMENT_TARGET")
                .map(String::as_str),
            c.want,
            "{}",
            c.name
        );
    }
}

#[test]
fn macos_xcodegen_app_info_plist_carries_the_project_minimum_not_the_sdk_version() {
    let td = tempfile::tempdir().unwrap();
    let tc = macos_27_2_toolchain(td.path());
    let yml = |dt: &str| {
        format!(
            "name: AuditMac\noptions:\n  bundleIdPrefix: invalid.example\n{dt}targets:\n  AuditMac:\n    type: application\n    platform: macOS\n    settings:\n      base:\n        GENERATE_INFOPLIST_FILE: YES\n"
        )
    };
    let plist_min = |proj: &crate::pbxproj_build::PbxProject| {
        let t = target(proj, "AuditMac");
        let min_os = resolve_target_min_os(t, &tc, None).unwrap();
        let note = sdk_default_deployment_target_note(t, tc.platform, None, &min_os);
        let plist = build_resolved_app_info_plist_with_manifest(
            t,
            &t.bundle_id,
            "1.0",
            "1",
            &min_os,
            "27.2",
            Some(&tc.sdk_manifest),
        )
        .unwrap();
        let ls_min = plist
            .get("LSMinimumSystemVersion")
            .and_then(|v| v.as_string())
            .map(str::to_string);
        (min_os, ls_min, note)
    };

    let set = parse_yml(
        td.path(),
        &yml("  deploymentTarget:\n    macOS: \"14.0\"\n"),
    );
    let (min_os, ls_min, note) = plist_min(&set);
    assert_eq!(min_os, "14.0", "compile/link minimum");
    assert_eq!(ls_min.as_deref(), Some("14.0"));
    assert_eq!(note, None, "a chosen deployment target needs no note");

    // Unset: Xcode (and XcodeGen) build for the SDK default; the build says so.
    let unset = parse_yml(td.path(), &yml(""));
    let (min_os, ls_min, note) = plist_min(&unset);
    assert_eq!(min_os, "27.2");
    assert_eq!(ls_min.as_deref(), Some("27.2"));
    let note = note.expect("note for the SDK default");
    assert!(
        note.starts_with(
            "XCLOOM-DEPLOYMENT-TARGET-DEFAULT: target 'AuditMac' sets no MACOSX_DEPLOYMENT_TARGET"
        ),
        "{note}"
    );
    assert!(note.contains("built for 27.2, the SDK default"), "{note}");
}

#[test]
fn ios_targets_count_the_repo_minimum_as_a_chosen_deployment_target() {
    let td = tempfile::tempdir().unwrap();
    let proj = parse_yml(
        td.path(),
        "name: Phone\ntargets:\n  Phone:\n    type: application\n    platform: iOS\n",
    );
    let t = target(&proj, "Phone");
    let ios = ApplePlatform::IosSimulator;
    assert!(sdk_default_deployment_target_note(t, ios, None, "27.2").is_some());
    assert_eq!(
        sdk_default_deployment_target_note(t, ios, Some("17.0"), "17.0"),
        None
    );
    // The repo minimum is an iOS setting; it does not choose a macOS deployment target.
    assert!(
        sdk_default_deployment_target_note(t, ApplePlatform::MacOs, Some("17.0"), "27.2").is_some()
    );
}

#[test]
fn momc_deployment_target_emits_two_separate_args_for_every_apple_platform() {
    let cases = [
        (ApplePlatform::Ios, "15.0", "--iphoneos-deployment-target"),
        (
            ApplePlatform::IosSimulator,
            "16.4",
            "--iphoneos-deployment-target",
        ),
        (ApplePlatform::MacOs, "14.0", "--macosx-deployment-target"),
        (
            ApplePlatform::WatchOs,
            "10.0",
            "--watchos-deployment-target",
        ),
        (ApplePlatform::TvOs, "17.0", "--appletvos-deployment-target"),
        (ApplePlatform::VisionOs, "2.0", "--xros-deployment-target"),
    ];
    for (platform, min_os, expected_flag) in cases {
        let args = resources::momc_deployment_target_args(platform, min_os);
        assert_eq!(args, [expected_flag.to_string(), min_os.to_string()]);
        assert!(
            !args[0].contains('='),
            "momc silently ignores --<platform>-deployment-target=<ver>; must be two args"
        );
    }
}

#[cfg(unix)]
#[test]
fn momc_generate_passes_two_arg_deployment_target_to_tool() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let cache = td.path().join("cache");
    let model = repo.join("App.xcdatamodeld/Model.xcdatamodel");
    fs::create_dir_all(&model).unwrap();
    fs::create_dir_all(&cache).unwrap();
    fs::write(model.join("contents"), "<model/>").unwrap();

    // Stub mirrors real Xcode 27.2 (27B52) `xcrun momc --action generate`: requires two separate
    // argv tokens (`--iphoneos-deployment-target` `<ver>`) to emit `Identifiable` conformances.
    let stub = td.path().join("fake-momc-dt.sh");
    let argv_log = td.path().join("momc-argv.txt");
    xcloom_test_support::write_cached_stub_script(
        &stub,
        &format!(
            r#"#!/bin/sh
set -eu
out=""
for arg in "$@"; do
  printf '%s\n' "$arg" >> "{log}"
  out="$arg"
done
printf 'extension Item : Identifiable {{}}\n' > "$out/Item+CoreDataProperties.swift"
"#,
            log = argv_log.display()
        ),
    );

    let mut tc = synthetic_test_toolchain(td.path(), None);
    tc.platform = ApplePlatform::IosSimulator;
    tc.momc_bin = Some(stub);
    let stat_cache = crate::spm_graph::StatHashCache::in_memory();
    let hdr_cache = std::sync::Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cache,
        global_cache_dir: None,
        shared_module_cache: td.path(),
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };

    let generated = resources::generate_momc_sources_cached(
        &[repo.join("App.xcdatamodeld")],
        &repo,
        "App",
        "15.0",
        Some("5.0"),
        &ctx,
    )
    .unwrap();
    assert_eq!(generated.swift_files.len(), 1);
    let logged: Vec<String> = fs::read_to_string(&argv_log)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert!(
        logged
            .windows(2)
            .any(|w| w[0] == "--iphoneos-deployment-target" && w[1] == "15.0"),
        "expected two-arg deployment target in momc argv, got: {logged:?}"
    );
    assert!(
        !logged
            .iter()
            .any(|a| a.starts_with("--iphoneos-deployment-target=")),
        "must not emit single-arg = form: {logged:?}"
    );
}
