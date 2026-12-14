//! Deployment targets of XcodeGen (`project.yml`) targets: which build setting each platform
//! reads, XcodeGen's precedence between `options.deploymentTarget`, target `deploymentTarget`,
//! `settings` and `.xcconfig` files, and the minimum OS the built app's Info.plist carries.

use super::tests::synthetic_test_toolchain;
use super::toolchain::{resolve_target_min_os, sdk_default_deployment_target_note};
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

#[test]
fn info_plist_minimum_os_version_preserves_exact_deployment_target_spelling() {
    let td = tempfile::tempdir().unwrap();
    let tc = synthetic_test_toolchain(td.path(), None);

    for (raw_dt, norm_dt, expected_plist_dt) in [
        ("18", "18.0", "18"),
        ("18.0", "18.0", "18.0"),
        ("18.0.0", "18.0", "18.0.0"),
        ("18.2.0", "18.2", "18.2.0"),
        // When a CLI/repo override selects a different version than the target's build setting,
        // the override wins instead of stale raw build_settings.
        ("16", "18.0", "18.0"),
    ] {
        let proj = parse_yml(
            td.path(),
            &format!(
                "name: DtApp\ntargets:\n  DtApp:\n    type: application\n    platform: iOS\n    settings:\n      base:\n        GENERATE_INFOPLIST_FILE: YES\n        IPHONEOS_DEPLOYMENT_TARGET: \"{raw_dt}\"\n"
            ),
        );
        let t = target(&proj, "DtApp");
        let plist = build_resolved_app_info_plist_with_manifest(
            t,
            "com.example.dtapp",
            "1.0",
            "1",
            norm_dt,
            "27.2",
            Some(&tc.sdk_manifest),
        )
        .unwrap();
        assert_eq!(
            plist.get("MinimumOSVersion").and_then(|v| v.as_string()),
            Some(expected_plist_dt),
            "raw={raw_dt}, norm={norm_dt}"
        );
    }
}

#[test]
fn info_plist_preserves_source_bundle_version_and_elides_unset_current_project_version() {
    let td = tempfile::tempdir().unwrap();
    let tc = synthetic_test_toolchain(td.path(), None);

    // 1. Source Info.plist literal CFBundleVersion ("9999") is preserved even when
    //    CURRENT_PROJECT_VERSION = 1 is also set in build settings (Kickstarter).
    let lit_plist = td.path().join("Literal-Info.plist");
    fs::write(
        &lit_plist,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleShortVersionString</key><string>3.4.5</string>
  <key>CFBundleVersion</key><string>9999</string>
</dict></plist>"#,
    )
    .unwrap();
    let proj_lit = parse_yml(
        td.path(),
        "name: LitApp\ntargets:\n  LitApp:\n    type: application\n    platform: iOS\n    settings:\n      base:\n        INFOPLIST_FILE: Literal-Info.plist\n        GENERATE_INFOPLIST_FILE: NO\n        MARKETING_VERSION: \"1.0\"\n        CURRENT_PROJECT_VERSION: \"1\"\n",
    );
    let t_lit = target(&proj_lit, "LitApp");
    let out_lit = build_resolved_app_info_plist_with_manifest(
        t_lit,
        "com.example.lit",
        &t_lit.marketing_version,
        &t_lit.current_project_version,
        "18.0",
        "27.2",
        Some(&tc.sdk_manifest),
    )
    .unwrap();
    assert_eq!(
        out_lit
            .get("CFBundleShortVersionString")
            .and_then(|v| v.as_string()),
        Some("3.4.5")
    );
    assert_eq!(
        out_lit.get("CFBundleVersion").and_then(|v| v.as_string()),
        Some("9999")
    );

    // 2. Source Info.plist custom macro (${VERSION_LONG}) expands cleanly while unset
    //    CURRENT_PROJECT_VERSION stays empty (WordPress) and omitted keys stay omitted.
    let macro_plist = td.path().join("Macro-Info.plist");
    fs::write(
        &macro_plist,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleVersion</key><string>${VERSION_LONG}</string>
</dict></plist>"#,
    )
    .unwrap();
    let proj_macro = parse_yml(
        td.path(),
        "name: MacroApp\ntargets:\n  MacroApp:\n    type: application\n    platform: iOS\n    settings:\n      base:\n        INFOPLIST_FILE: Macro-Info.plist\n        GENERATE_INFOPLIST_FILE: NO\n        VERSION_LONG: \"27.5.0.0\"\n",
    );
    let t_macro = target(&proj_macro, "MacroApp");
    assert_eq!(t_macro.current_project_version, "");
    let out_macro = build_resolved_app_info_plist_with_manifest(
        t_macro,
        "com.example.macro",
        &t_macro.marketing_version,
        &t_macro.current_project_version,
        "18.0",
        "27.2",
        Some(&tc.sdk_manifest),
    )
    .unwrap();
    assert_eq!(
        out_macro.get("CFBundleVersion").and_then(|v| v.as_string()),
        Some("27.5.0.0")
    );
    assert!(
        !out_macro.contains_key("CFBundleShortVersionString"),
        "source Info.plist omitting CFBundleShortVersionString must stay without it"
    );

    // 3. GENERATE_INFOPLIST_FILE = YES with unset CURRENT_PROJECT_VERSION elides CFBundleVersion,
    //    whereas setting CURRENT_PROJECT_VERSION = 42 emits "42".
    let proj_gen_unset = parse_yml(
        td.path(),
        "name: GenUnset\ntargets:\n  GenUnset:\n    type: application\n    platform: iOS\n    settings:\n      base:\n        GENERATE_INFOPLIST_FILE: YES\n",
    );
    let t_unset = target(&proj_gen_unset, "GenUnset");
    assert_eq!(t_unset.current_project_version, "");
    let out_unset = build_resolved_app_info_plist_with_manifest(
        t_unset,
        "com.example.genunset",
        &t_unset.marketing_version,
        &t_unset.current_project_version,
        "18.0",
        "27.2",
        Some(&tc.sdk_manifest),
    )
    .unwrap();
    assert!(!out_unset.contains_key("CFBundleVersion"));

    let proj_gen_set = parse_yml(
        td.path(),
        "name: GenSet\ntargets:\n  GenSet:\n    type: application\n    platform: iOS\n    settings:\n      base:\n        GENERATE_INFOPLIST_FILE: YES\n        CURRENT_PROJECT_VERSION: \"42\"\n",
    );
    let t_set = target(&proj_gen_set, "GenSet");
    assert_eq!(t_set.current_project_version, "42");
    let out_set = build_resolved_app_info_plist_with_manifest(
        t_set,
        "com.example.genset",
        &t_set.marketing_version,
        &t_set.current_project_version,
        "18.0",
        "27.2",
        Some(&tc.sdk_manifest),
    )
    .unwrap();
    assert_eq!(
        out_set.get("CFBundleVersion").and_then(|v| v.as_string()),
        Some("42")
    );

    // 4. XcodeGen `info.properties` with literal version keys and unset `MARKETING_VERSION` /
    //    `CURRENT_PROJECT_VERSION` (no `GENERATE_INFOPLIST_FILE = YES`) must preserve both keys,
    //    and conflicting build settings must not overwrite them either.
    let proj_props = parse_yml(
        td.path(),
        "name: PropsApp\ntargets:\n  PropsApp:\n    type: application\n    platform: iOS\n    info:\n      path: App/Info.plist\n      properties:\n        CFBundleShortVersionString: \"2.3.0\"\n        CFBundleVersion: \"45\"\n",
    );
    let t_props = target(&proj_props, "PropsApp");
    assert_eq!(t_props.marketing_version, "");
    assert_eq!(t_props.current_project_version, "");
    let out_props = build_resolved_app_info_plist_with_manifest(
        t_props,
        "com.example.props",
        &t_props.marketing_version,
        &t_props.current_project_version,
        "18.0",
        "27.2",
        Some(&tc.sdk_manifest),
    )
    .unwrap();
    assert_eq!(
        out_props
            .get("CFBundleShortVersionString")
            .and_then(|v| v.as_string()),
        Some("2.3.0"),
        "XcodeGen info.properties CFBundleShortVersionString must not be wiped when MARKETING_VERSION is unset"
    );
    assert_eq!(
        out_props.get("CFBundleVersion").and_then(|v| v.as_string()),
        Some("45"),
        "XcodeGen info.properties CFBundleVersion must not be wiped when CURRENT_PROJECT_VERSION is unset"
    );

    let proj_props_conflict = parse_yml(
        td.path(),
        "name: PropsConflict\ntargets:\n  PropsConflict:\n    type: application\n    platform: iOS\n    info:\n      path: App/Info.plist\n      properties:\n        CFBundleShortVersionString: \"2.3.0\"\n        CFBundleVersion: \"45\"\n    settings:\n      base:\n        MARKETING_VERSION: \"9.9\"\n        CURRENT_PROJECT_VERSION: \"999\"\n",
    );
    let t_props_c = target(&proj_props_conflict, "PropsConflict");
    let out_props_c = build_resolved_app_info_plist_with_manifest(
        t_props_c,
        "com.example.propsc",
        &t_props_c.marketing_version,
        &t_props_c.current_project_version,
        "18.0",
        "27.2",
        Some(&tc.sdk_manifest),
    )
    .unwrap();
    assert_eq!(
        out_props_c
            .get("CFBundleShortVersionString")
            .and_then(|v| v.as_string()),
        Some("2.3.0")
    );
    assert_eq!(
        out_props_c
            .get("CFBundleVersion")
            .and_then(|v| v.as_string()),
        Some("45")
    );

    // 5. Explicit `GENERATE_INFOPLIST_FILE = YES` together with a source `INFOPLIST_FILE`
    //    overrides literal version keys with `MARKETING_VERSION` / `CURRENT_PROJECT_VERSION`
    //    (eliding empty ones), matching real Xcode 27.2 precedence.
    let proj_gen_override = parse_yml(
        td.path(),
        "name: GenOverride\ntargets:\n  GenOverride:\n    type: application\n    platform: iOS\n    settings:\n      base:\n        INFOPLIST_FILE: Literal-Info.plist\n        GENERATE_INFOPLIST_FILE: YES\n        MARKETING_VERSION: \"8.0\"\n",
    );
    let t_gen_ov = target(&proj_gen_override, "GenOverride");
    let out_gen_ov = build_resolved_app_info_plist_with_manifest(
        t_gen_ov,
        "com.example.genov",
        &t_gen_ov.marketing_version,
        &t_gen_ov.current_project_version,
        "18.0",
        "27.2",
        Some(&tc.sdk_manifest),
    )
    .unwrap();
    assert_eq!(
        out_gen_ov
            .get("CFBundleShortVersionString")
            .and_then(|v| v.as_string()),
        Some("8.0")
    );
    assert!(
        !out_gen_ov.contains_key("CFBundleVersion"),
        "GENERATE_INFOPLIST_FILE=YES with unset CURRENT_PROJECT_VERSION must elide CFBundleVersion"
    );
}
