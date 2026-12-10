use crate::local_pipeline::xcodebuild::{build_local_xcodebuild_cmd, LocalXcodebuildCmdInput};
use crate::local_pipeline::*;
use crate::scheme_discovery::*;
use crate::toolchain_select::*;
use crate::zero_trust::*;
use crate::*;
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use xcloom_asc::AscCredentials;
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};
use xcloom_core::plist_ext::read_plist_preserving_format;

#[test]
pub(super) fn untrusted_pr_expanded_show_build_settings_json_catches_var_concat_and_project_dir_path(
) {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(repo.join("sub/executable_path")).unwrap();

    // 1. Expanded `$(A)$(B)` -> `OTHER_LDFLAGS = " @evil.rsp"` rejected!
    let bad_concat = serde_json::json!([{
        "action": "build",
            "target": "Probe",
            "buildSettings": {
            "SRCROOT": repo.to_string_lossy(),
            "PROJECT_DIR": repo.to_string_lossy(),
            "ENABLE_USER_SCRIPT_SANDBOXING": "YES",
            "OTHER_LDFLAGS": " @evil.rsp"
        }
    }])
    .to_string();
    let err = audit_expanded_xcode_build_settings_json(&bad_concat, &repo, "test")
        .expect_err("expanded @evil.rsp MUST be rejected");
    assert!(err.to_string().contains("OTHER_LDFLAGS"), "got: {err}");

    // 2. Expanded `--ld-path=/tmp/ld.sh` rejected!
    let bad_ld = serde_json::json!([{
        "action": "build",
            "target": "Probe",
            "buildSettings": {
            "SRCROOT": repo.to_string_lossy(),
            "ENABLE_USER_SCRIPT_SANDBOXING": "YES",
            "OTHER_LDFLAGS": "--ld-path=/tmp/ld.sh"
        }
    }])
    .to_string();
    assert!(audit_expanded_xcode_build_settings_json(&bad_ld, &repo, "test").is_err());

    // 3. Expanded `SRCROOT = repo/sub` with regular file `sub/executable_path/Frameworks` rejected!
    fs::write(repo.join("sub/executable_path/Frameworks"), "-ObjC\n").unwrap();
    let bad_srcroot = serde_json::json!([{
        "action": "build",
            "target": "Probe",
            "buildSettings": {
            "SRCROOT": repo.join("sub").to_string_lossy(),
            "ENABLE_USER_SCRIPT_SANDBOXING": "YES",
            "LD_RUNPATH_SEARCH_PATHS": " @executable_path/Frameworks"
        }
    }])
    .to_string();
    assert!(audit_expanded_xcode_build_settings_json(&bad_srcroot, &repo, "test").is_err());

    // 4. Clean expanded settings (including Xcode's `@loader_path/../Frameworks` default) PASS!
    let clean_json = serde_json::json!([{
        "action": "build",
            "target": "Probe",
            "buildSettings": {
            "SRCROOT": repo.to_string_lossy(),
            "PROJECT_DIR": repo.to_string_lossy(),
            "ENABLE_USER_SCRIPT_SANDBOXING": "YES",
            "LD_RUNPATH_SEARCH_PATHS": " @executable_path/Frameworks @executable_path/../Frameworks",
            "LD_RUNPATH_SEARCH_PATHS_YES": "@loader_path/../Frameworks",
            "OTHER_SWIFT_FLAGS": "-DDEBUG -Xfrontend -warn-long-function-bodies=500",
            "OTHER_LDFLAGS": "-ObjC -framework Foundation -Wl,-rpath,@loader_path/Frameworks"
        }
    }])
    .to_string();
    audit_expanded_xcode_build_settings_json(&clean_json, &repo, "test")
        .expect("clean expanded buildSettings must pass");
}

#[test]
pub(super) fn untrusted_pr_pbxproj_malformed_fails_closed() {
    let td = tempfile::tempdir().unwrap();
    let malformed_cases: &[(&str, &[u8])] = &[
        ("truncated", b"// !$*UTF8*$!\n{ objects = { AAAA = {"),
        ("trailing", b"// !$*UTF8*$!\n{ objects = {}; } trailing_garbage"),
        (
            "duplicate_keys",
            b"// !$*UTF8*$!\n{ objects = { A = { isa = PBXShellScriptBuildPhase; }; A = { isa = PBXGroup; }; }; }\n",
        ),
        ("non_dict_root", b"(\"array\", \"root\")\n"),
        (
            "unclosed_array",
            b"// !$*UTF8*$!\n{ objects = { A = { buildSettings = { OTHER_LDFLAGS = (\"-ObjC\" }; }; }; }\n",
        ),
        ("non_utf8", b"\xff\xfe{ objects = {}; }"),
    ];
    for (name, bytes) in malformed_cases {
        let repo = td.path().join(name);
        fs::create_dir_all(repo.join("App.xcodeproj")).unwrap();
        fs::write(repo.join("App.xcodeproj/project.pbxproj"), bytes).unwrap();
        assert!(
            enforce_repo_plugin_policy(&repo, false).is_err(),
            "malformed .pbxproj `{name}` MUST fail closed"
        );
    }
}

#[test]
pub(super) fn untrusted_pr_xcconfig_project_yml_and_cli_args_checked_identically() {
    let td = tempfile::tempdir().unwrap();

    // 1. `.xcconfig`: scalar, multi-line `\` continuation, `#include`, escaping `#include`,
    //    and `-Wl,-rpath,@rpath/evil.rsp` + repo file.
    let xcc_multiline = td.path().join("xcc_multiline");
    fs::create_dir_all(&xcc_multiline).unwrap();
    fs::write(
        xcc_multiline.join("Evil.xcconfig"),
        "OTHER_LDFLAGS = -ObjC \\\n  @evil.rsp\n",
    )
    .unwrap();
    assert!(enforce_repo_plugin_policy(&xcc_multiline, false).is_err());

    // `.xcconfig` does NOT treat `/* ... */` as block comments (matches real Xcode):
    let xcc_slash_star = td.path().join("xcc_slash_star");
    fs::create_dir_all(&xcc_slash_star).unwrap();
    fs::write(
        xcc_slash_star.join("Hidden.xcconfig"),
        "XX_C1 = a /*\nOTHER_LDFLAGS = @evil.rsp\nXX_C2 = */ b\n",
    )
    .unwrap();
    assert!(
        enforce_repo_plugin_policy(&xcc_slash_star, false).is_err(),
        "assignment between /* and */ in .xcconfig MUST be rejected"
    );

    let xcc_inc = td.path().join("xcc_inc");
    fs::create_dir_all(&xcc_inc).unwrap();
    fs::write(xcc_inc.join("hidden.txt"), "OTHER_LDFLAGS = @evil.rsp\n").unwrap();
    fs::write(xcc_inc.join("Main.xcconfig"), "#include \"hidden.txt\"\n").unwrap();
    assert!(enforce_repo_plugin_policy(&xcc_inc, false).is_err());

    let xcc_escape = td.path().join("xcc_escape");
    fs::create_dir_all(&xcc_escape).unwrap();
    fs::write(
        xcc_escape.join("Main.xcconfig"),
        "#include? \"../../outside.xcconfig\"\n",
    )
    .unwrap();
    assert!(enforce_repo_plugin_policy(&xcc_escape, false).is_err());

    let xcc_wl = td.path().join("xcc_wl");
    fs::create_dir_all(xcc_wl.join("rpath")).unwrap();
    fs::write(xcc_wl.join("rpath/evil.rsp"), "-ObjC\n").unwrap();
    fs::write(
        xcc_wl.join("Main.xcconfig"),
        "OTHER_LDFLAGS = -Wl,-rpath,@rpath/evil.rsp\n",
    )
    .unwrap();
    assert!(enforce_repo_plugin_policy(&xcc_wl, false).is_err());

    let xcc_clean = td.path().join("xcc_clean");
    fs::create_dir_all(&xcc_clean).unwrap();
    fs::write(
        xcc_clean.join("Clean.xcconfig"),
        "LD_RUNPATH_SEARCH_PATHS = $(inherited) @executable_path/Frameworks\nOTHER_LDFLAGS = -ObjC -Wl,-rpath,@loader_path/Frameworks\n",
    )
    .unwrap();
    enforce_repo_plugin_policy(&xcc_clean, false).unwrap();

    // 2. `project.yml`: array settings, scripts, preGenCommand, malformed YAML.
    let yml_arr = td.path().join("yml_arr");
    fs::create_dir_all(&yml_arr).unwrap();
    fs::write(
        yml_arr.join("project.yml"),
        "name: Evil\ntargets:\n  App:\n    type: application\n    platform: iOS\n    settings:\n      base:\n        OTHER_LDFLAGS:\n          - \"@evil.rsp\"\n",
    )
    .unwrap();
    assert!(enforce_repo_plugin_policy(&yml_arr, false).is_err());

    let yml_script = td.path().join("yml_script");
    fs::create_dir_all(&yml_script).unwrap();
    fs::write(
        yml_script.join("project.yml"),
        "name: Evil\ntargets:\n  App:\n    type: application\n    platform: iOS\n    preBuildScripts:\n      - script: id\n",
    )
    .unwrap();
    assert!(enforce_repo_plugin_policy(&yml_script, false).is_err());

    let yml_pregen = td.path().join("yml_pregen");
    fs::create_dir_all(&yml_pregen).unwrap();
    fs::write(
        yml_pregen.join("project.yml"),
        "name: Evil\noptions:\n  preGenCommand: touch /tmp/pwn\n",
    )
    .unwrap();
    assert!(enforce_repo_plugin_policy(&yml_pregen, false).is_err());

    let yml_bad = td.path().join("yml_bad");
    fs::create_dir_all(&yml_bad).unwrap();
    fs::write(yml_bad.join("project.yml"), "name: [unterminated\n").unwrap();
    assert!(enforce_repo_plugin_policy(&yml_bad, false).is_err());

    // 3. CLI `extra_xcode_args` with `-xcconfig` outside repo or `@rpath/evil.rsp`
    let cli_repo = td.path().join("cli_repo");
    fs::create_dir_all(&cli_repo).unwrap();
    assert!(validate_local_untrusted_pr_inputs(
        &cli_repo,
        "build",
        None,
        &["LD_RUNPATH_SEARCH_PATHS=@rpath/evil.rsp".into()],
    )
    .is_err());
    assert!(validate_local_untrusted_pr_inputs(
        &cli_repo,
        "build",
        None,
        &["-xcconfig".into(), "/etc/passwd".into()],
    )
    .is_err());
}

#[test]
pub(super) fn untrusted_pr_broad_flags_arch_conditions_and_module_map_file_rules() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(repo.join("Pods/Foo")).unwrap();
    let in_repo_mm = repo.join("Pods/Foo/Foo.modulemap");
    fs::write(&in_repo_mm, "module Foo {}\n").unwrap();

    // 1. Broad `*FLAGS*` rule: ANY key containing `FLAGS` uses strict allowlist!
    for (k, v) in [
        (
            "LD_ADDITIONAL_DEPLOYMENT_TARGET_FLAGS",
            "-B$(SRCROOT)/tools/",
        ),
        ("CLANG_TOOLCHAIN_FLAGS", "$(XX_E)@evil.rsp"),
        (
            "CLANG_TOOLCHAIN_FLAGS",
            "-fno-integrated-as -B$(SRCROOT)/tools/",
        ),
        (
            "SWIFT_TOOLCHAIN_FLAGS",
            "-load-plugin-executable /tmp/plug#X",
        ),
        ("CUSTOM_TOOL_FLAGS", "-B$(SRCROOT)/tools/"),
        ("CUSTOM_TOOL_FLAGS", "@evil.rsp"),
        ("CUSTOM_TOOL_FLAGS", "-load-plugin-executable /tmp/x#X"),
        ("CUSTOM_TOOL_FLAGS", "-unknown-evil-option=1"),
        ("OTHER_CFLAGS", "-unknown-evil-option=1"),
    ] {
        assert!(
            contains_compiler_plugin_or_macro_flag_in_dirs(k, v, std::slice::from_ref(&repo)),
            "expected broad *FLAGS* allowlist to reject `{k} = {v}`"
        );
        let exp_json = serde_json::json!([{
            "action": "build",
            "target": "Probe",
            "buildSettings": {
                "SRCROOT": repo.to_string_lossy(),
                "ENABLE_USER_SCRIPT_SANDBOXING": "YES",
                k: v
            }
        }])
        .to_string();
        assert!(
            audit_expanded_xcode_build_settings_json(&exp_json, &repo, "test").is_err(),
            "expected expanded audit to reject `{k} = {v}`"
        );
    }

    // Benign `*FLAGS*` settings and exact Xcode built-in Java defaults pass!
    assert!(!contains_compiler_plugin_or_macro_flag_in_dirs(
        "CUSTOM_TOOL_FLAGS",
        "-DDEBUG -O2 -Wall",
        std::slice::from_ref(&repo),
    ));
    assert!(!contains_compiler_plugin_or_macro_flag_in_dirs(
        "ASSETCATALOG_OTHER_FLAGS",
        "$(inherited) --enable-icon-stack-fallback-generation=disabled",
        std::slice::from_ref(&repo),
    ));
    let java_defaults_json = serde_json::json!([{
        "action": "build",
            "target": "Probe",
            "buildSettings": {
            "SRCROOT": repo.to_string_lossy(),
            "ENABLE_USER_SCRIPT_SANDBOXING": "YES",
            "JAVAC_DEFAULT_FLAGS": "-J-Xms64m -J-XX:NewSize=4M -J-Dfile.encoding=UTF8",
            "JAVA_JAR_FLAGS": "cv",
            "JAVA_ZIP_FLAGS": "-urg",
            "JIKES_DEFAULT_FLAGS": "+E +OLDCSO"
        }
    }])
    .to_string();
    audit_expanded_xcode_build_settings_json(&java_defaults_json, &repo, "test")
        .expect("exact Xcode built-in Java *FLAGS defaults must pass");

    // Tampered `JAVA_JAR_FLAGS` MUST be rejected!
    let java_tampered_json = serde_json::json!([{
        "action": "build",
            "target": "Probe",
            "buildSettings": {
            "SRCROOT": repo.to_string_lossy(),
            "ENABLE_USER_SCRIPT_SANDBOXING": "YES",
            "JAVA_JAR_FLAGS": "-B/tmp/tools/"
        }
    }])
    .to_string();
    assert!(audit_expanded_xcode_build_settings_json(&java_tampered_json, &repo, "test").is_err());

    // 2. `[arch=...]` conditional settings rejected (both `.pbxproj` & `.xcconfig`), except
    //    benign `EXCLUDED_SOURCE_FILE_NAMES[arch=*]` / `INCLUDED_SOURCE_FILE_NAMES[arch=*]`.
    assert!(contains_compiler_plugin_or_macro_flag(
        "XX_MY[arch=arm64]",
        "-B$(SRCROOT)/tools/"
    ));
    assert!(contains_compiler_plugin_or_macro_flag(
        "OTHER_LDFLAGS[arch=arm64]",
        "-ObjC"
    ));
    assert!(!contains_compiler_plugin_or_macro_flag(
        "EXCLUDED_SOURCE_FILE_NAMES[arch=*]",
        "Assets/input_video.mp4"
    ));
    let arch_xcc = td.path().join("arch_xcc");
    fs::create_dir_all(&arch_xcc).unwrap();
    fs::write(
        arch_xcc.join("Arch.xcconfig"),
        "XX_MY[arch=arm64] = -B$(SRCROOT)/tools/\nOTHER_LDFLAGS = $(XX_MY)\n",
    )
    .unwrap();
    assert!(enforce_repo_plugin_policy(&arch_xcc, false).is_err());

    // 3. `untrusted_preflight_arch_sdk_matrix` covers all platforms cleanly.
    assert_eq!(
        untrusted_preflight_arch_sdk_matrix(ApplePlatform::Ios),
        &[("arm64", "iphoneos")]
    );
    assert_eq!(
        untrusted_preflight_arch_sdk_matrix(ApplePlatform::IosSimulator),
        &[("arm64", "iphonesimulator"), ("x86_64", "iphonesimulator")]
    );
    assert_eq!(
        untrusted_preflight_arch_sdk_matrix(ApplePlatform::MacOs),
        &[("arm64", "macosx"), ("x86_64", "macosx")]
    );

    // 4. CocoaPods `-fmodule-map-file=` (in-repo / PODS_ROOT allowed; escaping / `/etc/passwd` rejected!)
    let in_repo_flag = format!("-fmodule-map-file={}", in_repo_mm.display());
    for (k, v) in [
        (
            "OTHER_SWIFT_FLAGS",
            "$(inherited) -D COCOAPODS -Xcc -fmodule-map-file=${PODS_ROOT}/Headers/Public/Foo/Foo.modulemap",
        ),
        (
            "OTHER_CFLAGS",
            "$(inherited) -fmodule-map-file=$(SRCROOT)/Pods/Foo/Foo.modulemap -fstack-protector-strong",
        ),
        ("OTHER_CFLAGS", in_repo_flag.as_str()),
        (
            "OTHER_SWIFT_FLAGS",
            "-Xfrontend -disable-reflection-metadata",
        ),
        ("OTHER_LDFLAGS", "-Xlinker -interposable"),
    ] {
        assert!(
            !contains_compiler_plugin_or_macro_flag_in_dirs(k, v, std::slice::from_ref(&repo)),
            "expected legitimate CocoaPods/OSS flag `{k} = {v}` to pass"
        );
    }
    let expanded_mm_ok = serde_json::json!([{
        "action": "build",
            "target": "Probe",
            "buildSettings": {
            "SRCROOT": repo.to_string_lossy(),
            "ENABLE_USER_SCRIPT_SANDBOXING": "YES",
            "OTHER_CFLAGS": in_repo_flag,
            "OTHER_SWIFT_FLAGS": format!("-D COCOAPODS -Xcc -fmodule-map-file={}", in_repo_mm.display())
        }
    }])
    .to_string();
    audit_expanded_xcode_build_settings_json(&expanded_mm_ok, &repo, "test")
        .expect("expanded in-repo -fmodule-map-file= must pass");

    for (k, v) in [
        ("OTHER_CFLAGS", "-fmodule-map-file=/etc/passwd"),
        ("OTHER_CFLAGS", "-fmodule-map-file=../outside.modulemap"),
        (
            "OTHER_CFLAGS",
            "-fmodule-map-file=$(SRCROOT)/../outside.modulemap",
        ),
        ("OTHER_SWIFT_FLAGS", "-Xcc -fmodule-map-file=/etc/passwd"),
        (
            "OTHER_SWIFT_FLAGS",
            "-Xcc -fmodule-map-file=${PODS_ROOT}/../../outside.modulemap",
        ),
        ("OTHER_CFLAGS", "-I$(SRCROOT)/../outside"),
    ] {
        assert!(
            contains_compiler_plugin_or_macro_flag_in_dirs(k, v, std::slice::from_ref(&repo)),
            "expected escaping path flag `{k} = {v}` to be rejected"
        );
    }
    let expanded_mm_bad = serde_json::json!([{
        "action": "build",
            "target": "Probe",
            "buildSettings": {
            "SRCROOT": repo.to_string_lossy(),
            "ENABLE_USER_SCRIPT_SANDBOXING": "YES",
            "OTHER_CFLAGS": "-fmodule-map-file=/etc/passwd"
        }
    }])
    .to_string();
    assert!(audit_expanded_xcode_build_settings_json(&expanded_mm_bad, &repo, "test").is_err());
}

#[test]
pub(super) fn local_untrusted_pr_dirs_and_cache_policy_never_touch_shared_user_caches() {
    let td = tempfile::tempdir().unwrap();
    let cache_base = td.path().join("cache");
    let (t_l1, t_dd, t_work, t_lock) =
        resolve_local_pipeline_dirs(&cache_base, "repo123", false, None, None);
    let (u_l1, u_dd, u_work, u_lock) =
        resolve_local_pipeline_dirs(&cache_base, "repo123", true, None, None);
    assert_ne!(t_l1, u_l1);
    assert_ne!(t_dd, u_dd);
    assert_ne!(t_work, u_work);
    assert_ne!(t_lock, u_lock);
    assert!(u_l1.starts_with(cache_base.join("untrusted")));
    assert!(u_dd.starts_with(cache_base.join("untrusted")));
    assert!(u_work.starts_with(cache_base.join("untrusted")));
    assert!(u_lock.starts_with(cache_base.join("untrusted")));

    // Even with explicit env overrides, untrusted local runs stay strictly isolated.
    let custom_cas = td.path().join("custom-cas");
    let custom_dd = td.path().join("custom-dd");
    let (u_l1_ov, u_dd_ov, _, _) = resolve_local_pipeline_dirs(
        &cache_base,
        "repo123",
        true,
        Some(custom_cas.clone()),
        Some(custom_dd.clone()),
    );
    assert_eq!(u_l1_ov, custom_cas.join("untrusted"));
    assert_eq!(u_dd_ov, custom_dd.join("untrusted"));

    // `LocalCacheSession::set_untrusted_pr(true)` disables shared Xcode module & SwiftPM caches.
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let mut sess = worktree_cache::LocalCacheSession::new(&repo, &u_dd, &cache_base, &u_l1);
    sess.set_untrusted_pr(true);
    assert!(!sess.policy().shared_modules);
    assert!(!sess.policy().shared_spm);
}

#[test]
pub(super) fn build_local_xcodebuild_cmd_forwards_auth_flags_and_supports_xcode_archive_mode() {
    let auth = vec![
        "-allowProvisioningUpdates".into(),
        "-authenticationKeyPath".into(),
        "/tmp/AuthKey_TEST.p8".into(),
        "-authenticationKeyID".into(),
        "TESTKEY".into(),
        "-authenticationKeyIssuerID".into(),
        "00000000-0000-0000-0000-000000000001".into(),
    ];
    let mut cfg = XCLoomRepoConfig::default();
    cfg.build_settings
        .insert("SWIFT_OPTIMIZATION_LEVEL".into(), "-Osize".into());
    cfg.build_settings
        .insert("STRIP_INSTALLED_PRODUCT".into(), "YES".into());
    cfg.build_settings
        .insert("DEBUG_INFORMATION_FORMAT".into(), "dwarf-with-dsym".into());
    cfg.version_placeholders
        .insert("APP_BUILD_COMMIT".into(), "000000000".into());

    // 1. Default incremental archive mode (`xcodebuild build`) MUST still forward `auth_flags`.
    let inc_cmd = build_local_xcodebuild_cmd(&LocalXcodebuildCmdInput {
        container_args: &["-project".into(), "App.xcodeproj".into()],
        scheme: "App",
        cfg_name: "Debug",
        platform: ApplePlatform::Ios,
        dd_dir: Path::new("/tmp/dd"),
        archive_path: None,
        mode: "archive",
        use_xcode_archive: false,
        export_symbols: false,
        team_id: "TEAM123456",
        build_num: "202611200950",
        vcfg: Some(&cfg),
        comp_mode_override: None,
        local_resolved_min: None,
        cache_flags: &[],
        extra_xcode_args: &[],
        auth_flags: &auth,
        allow_untrusted_plugins: true,
        locked_packages: false,
        allow_device_keychain_signing: false,
    });
    assert_eq!(inc_cmd[1], "build");
    for flag in &auth {
        assert!(
            inc_cmd.contains(flag),
            "archive mode xcodebuild argv must include {flag}: {inc_cmd:?}"
        );
    }

    // 2. `--xcode-archive` mode runs `xcodebuild archive -archivePath ...` directly without
    // forcing `STRIP_INSTALLED_PRODUCT=NO` or `DEBUG_INFORMATION_FORMAT=dwarf`, embeds
    // `CURRENT_PROJECT_VERSION=<build_num>`, skips placeholder overwrites, and forwards `auth_flags`.
    let arch_cmd = build_local_xcodebuild_cmd(&LocalXcodebuildCmdInput {
        container_args: &["-project".into(), "App.xcodeproj".into()],
        scheme: "App",
        cfg_name: "Debug",
        platform: ApplePlatform::Ios,
        dd_dir: Path::new("/tmp/dd"),
        archive_path: Some(Path::new("/tmp/out/App.xcarchive")),
        mode: "archive",
        use_xcode_archive: true,
        export_symbols: false,
        team_id: "TEAM123456",
        build_num: "202611200950",
        vcfg: Some(&cfg),
        comp_mode_override: None,
        local_resolved_min: None,
        cache_flags: &[],
        extra_xcode_args: &[],
        auth_flags: &auth,
        allow_untrusted_plugins: true,
        locked_packages: true,
        allow_device_keychain_signing: false,
    });
    assert_eq!(arch_cmd[1], "archive");
    assert!(arch_cmd
        .windows(2)
        .any(|w| w == ["-archivePath", "/tmp/out/App.xcarchive"]));
    assert!(arch_cmd.contains(&"CURRENT_PROJECT_VERSION=202611200950".to_string()));
    assert!(arch_cmd.contains(&"STRIP_INSTALLED_PRODUCT=YES".to_string()));
    assert!(arch_cmd.contains(&"DEBUG_INFORMATION_FORMAT=dwarf-with-dsym".to_string()));
    assert!(arch_cmd.contains(&"-skipPackageUpdates".to_string()));
    assert!(arch_cmd.contains(&"-disableAutomaticPackageResolution".to_string()));
    assert!(arch_cmd.contains(&"-onlyUsePackageVersionsFromResolvedFile".to_string()));
    assert!(!arch_cmd.contains(&"STRIP_INSTALLED_PRODUCT=NO".to_string()));
    assert!(!arch_cmd.contains(&"DEBUG_INFORMATION_FORMAT=dwarf".to_string()));
    assert!(!arch_cmd.contains(&"CURRENT_PROJECT_VERSION=1".to_string()));
    assert!(!arch_cmd.contains(&"APP_BUILD_COMMIT=000000000".to_string()));
    for flag in &auth {
        assert!(
            arch_cmd.contains(flag),
            "--xcode-archive argv must include {flag}: {arch_cmd:?}"
        );
    }

    // 3. `build` mode never passes `auth_flags`.
    let build_cmd = build_local_xcodebuild_cmd(&LocalXcodebuildCmdInput {
        container_args: &["-project".into(), "App.xcodeproj".into()],
        scheme: "App",
        cfg_name: "Debug",
        platform: ApplePlatform::IosSimulator,
        dd_dir: Path::new("/tmp/dd"),
        archive_path: None,
        mode: "build",
        use_xcode_archive: false,
        export_symbols: false,
        team_id: "TEAM123456",
        build_num: "202611200950",
        vcfg: Some(&cfg),
        comp_mode_override: None,
        local_resolved_min: None,
        cache_flags: &[],
        extra_xcode_args: &[],
        auth_flags: &auth,
        allow_untrusted_plugins: true,
        locked_packages: false,
        allow_device_keychain_signing: false,
    });
    assert!(!build_cmd.contains(&"-allowProvisioningUpdates".to_string()));
    assert!(!build_cmd.contains(&"-disableAutomaticPackageResolution".to_string()));
    assert!(!build_cmd.contains(&"-onlyUsePackageVersionsFromResolvedFile".to_string()));
}

#[test]
pub(super) fn local_archive_default_is_read_only_with_empty_asc_write_calls() {
    let creds = AscCredentials {
        key_id: "READONLY1".into(),
        issuer_id: "00000000-0000-0000-0000-000000000001".into(),
        p8_path: PathBuf::from("/tmp/AuthKey_READONLY1.p8"),
    };

    // Default `LocalBuildOptions::default().allow_asc_writes` MUST be `false` (strict read-only).
    let default_opts = LocalBuildOptions::default();
    assert!(!default_opts.allow_asc_writes);

    // When `allow_asc_writes == false`, ZERO `-allowProvisioningUpdates` / `-authenticationKey*`
    // flags are produced and ASC auto-provisioning is disabled even when credentials exist.
    let ro_auth = resolve_local_asc_auth_flags(false, Some(&creds));
    assert!(
        ro_auth.is_empty(),
        "read-only default must never emit -allowProvisioningUpdates: {ro_auth:?}"
    );
    assert!(!resolve_local_allow_asc_auto_provision(false, false));
    assert!(!resolve_local_allow_asc_auto_provision(false, true));

    let ro_cmd = build_local_xcodebuild_cmd(&LocalXcodebuildCmdInput {
        container_args: &["-project".into(), "App.xcodeproj".into()],
        scheme: "App",
        cfg_name: "Debug",
        platform: ApplePlatform::Ios,
        dd_dir: Path::new("/tmp/dd"),
        archive_path: Some(Path::new("/tmp/out/App.xcarchive")),
        mode: "archive",
        use_xcode_archive: true,
        export_symbols: false,
        team_id: "TEAM123456",
        build_num: "202611200950",
        vcfg: None,
        comp_mode_override: None,
        local_resolved_min: None,
        cache_flags: &[],
        extra_xcode_args: &[],
        auth_flags: &ro_auth,
        allow_untrusted_plugins: true,
        locked_packages: false,
        allow_device_keychain_signing: false,
    });
    assert!(!ro_cmd.iter().any(|a| a == "-allowProvisioningUpdates"));
    assert!(!ro_cmd.iter().any(|a| a.starts_with("-authenticationKey")));

    // Opt-in `allow_asc_writes == true` unlocks `-allowProvisioningUpdates` (and auto-provision
    // only when `--xcode-export` is not set).
    let rw_auth = resolve_local_asc_auth_flags(true, Some(&creds));
    assert!(rw_auth.contains(&"-allowProvisioningUpdates".to_string()));
    assert!(rw_auth.contains(&"-authenticationKeyID".to_string()));
    assert!(resolve_local_allow_asc_auto_provision(true, false));
    assert!(!resolve_local_allow_asc_auto_provision(true, true));
}

#[tokio::test]
pub(super) async fn run_local_pipeline_default_read_only_and_archive_flags_hermetic() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let cache_dir = td.path().join("cache");

    // Injected fake credentials in tempdir (ZERO reads of host credentials, works on CI).
    let fake_p8 = td.path().join("AuthKey_HERMETIC1.p8");
    fs::write(
        &fake_p8,
        "-----BEGIN PRIVATE KEY-----\nDUMMY\n-----END PRIVATE KEY-----\n",
    )
    .unwrap();
    let fake_creds = AscCredentials {
        key_id: "HERMETIC1".into(),
        issuer_id: "00000000-0000-0000-0000-000000000001".into(),
        p8_path: fake_p8,
    };

    // Hermetic fake `xcodebuild` stub: records argv to `XCLOOM_TEST_ARGV_LOG`, optionally
    // creates a synthetic `.xcarchive` at `-archivePath` or exits 1 when requested.
    let stub_xc = td.path().join("fake-xcodebuild.sh");
    xcloom_test_support::write_cached_stub_script(
        &stub_xc,
        r#"#!/bin/sh
set -eu
if [ -n "${XCLOOM_TEST_ARGV_LOG:-}" ]; then
  printf '%s\n' "$@" > "$XCLOOM_TEST_ARGV_LOG"
fi
if [ "${XCLOOM_TEST_FAIL:-0}" = "1" ]; then
  echo "error: simulated build fail" >&2
  exit 1
fi
ARCH=""
DD=""
VER="1"
while [ $# -gt 0 ]; do
  case "$1" in
    -archivePath) ARCH="$2"; shift 2 ;;
    -derivedDataPath) DD="$2"; shift 2 ;;
    CURRENT_PROJECT_VERSION=*) VER="${1#CURRENT_PROJECT_VERSION=}"; shift ;;
    *) shift ;;
  esac
done
if [ -n "$ARCH" ]; then
  mkdir -p "$ARCH/Products/Applications/Stub.app"
  cat > "$ARCH/Products/Applications/Stub.app/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>Stub</string>
  <key>CFBundleIdentifier</key><string>com.example.stub</string>
  <key>CFBundleVersion</key><string>$VER</string>
</dict></plist>
EOF
  printf '\317\372\355\376' > "$ARCH/Products/Applications/Stub.app/Stub"
  exit 0
fi
exit 1
"#,
    );

    let make_cfg = |argv_log: &Path, fail: bool| {
        let mut cfg = XCLoomRepoConfig {
            project: "Stub.xcodeproj".into(),
            scheme: "Stub".into(),
            ..Default::default()
        };
        cfg.build_env.insert(
            "XCLOOM_TEST_ARGV_LOG".into(),
            argv_log.to_string_lossy().into_owned(),
        );
        cfg.build_env.insert(
            "XCLOOM_TEST_FAIL".into(),
            if fail { "1" } else { "0" }.into(),
        );
        cfg
    };

    // 1. Default read-only (allow_asc_writes=false) WITH injected creds: catches R1 & R10 on CI!
    let ro_log = td.path().join("ro.argv");
    let ro_arch = td.path().join("RO.xcarchive");
    let ro_res = run_local_pipeline(LocalBuildOptions {
        repo_dir: repo.clone(),
        mode: "archive".into(),
        scheme: "Stub".into(),
        platform: "ios".into(),
        archive_out: Some(ro_arch.clone()),
        build_number: Some("4242".into()),
        xcode_archive: true,
        xcode_export: false,
        allow_asc_writes: false,
        asc_creds_override: Some(fake_creds.clone()),
        cache_dir_override: Some(cache_dir.clone()),
        xcodebuild_bin_override: Some(stub_xc.clone()),
        resolved_repo_config: Some(make_cfg(&ro_log, true)),
        quiet: true,
        ..Default::default()
    })
    .await
    .expect("returns structured failure JSON");
    assert_eq!(
        ro_res["asc_write_calls"],
        json!([]),
        "read-only default must record 0 ASC writes: {ro_res}"
    );
    let ro_argv = fs::read_to_string(&ro_log).unwrap();
    assert!(
        !ro_argv.contains("-allowProvisioningUpdates"),
        "read-only argv must not include -allowProvisioningUpdates: {ro_argv}"
    );
    assert!(
        ro_argv.contains("CURRENT_PROJECT_VERSION=4242"),
        "R7: --build-number must reach xcodebuild argv: {ro_argv}"
    );
    assert!(
        ro_argv.contains("-archivePath") && ro_argv.contains("RO.xcarchive"),
        "R8: --archive-out must stage sibling -archivePath: {ro_argv}"
    );

    // 1b. Failed build with `--overwrite` MUST leave a pre-existing valid XCLoom `--archive-out`
    //     completely untouched (atomic staging, never pre-deleting before build succeeds!).
    let prev_arch = td.path().join("PrevValid.xcarchive");
    fs::create_dir_all(prev_arch.join("Products/Applications/PrevValid.app")).unwrap();
    fs::write(prev_arch.join("Info.plist"), b"previous-good-build").unwrap();
    xcloom_pack::write_xcloom_archive_sentinel(&prev_arch).unwrap();
    let prev_log = td.path().join("prev.argv");
    let prev_res = run_local_pipeline(LocalBuildOptions {
        repo_dir: repo.clone(),
        mode: "archive".into(),
        scheme: "Stub".into(),
        platform: "ios".into(),
        archive_out: Some(prev_arch.clone()),
        overwrite: true,
        xcode_archive: true,
        allow_asc_writes: false,
        asc_creds_override: Some(fake_creds.clone()),
        cache_dir_override: Some(cache_dir.clone()),
        xcodebuild_bin_override: Some(stub_xc.clone()),
        resolved_repo_config: Some(make_cfg(&prev_log, true)),
        quiet: true,
        ..Default::default()
    })
    .await
    .expect("returns structured failure JSON");
    assert_eq!(prev_res["status"], "failed");
    assert_eq!(
        fs::read(prev_arch.join("Info.plist")).unwrap(),
        b"previous-good-build",
        "failed build with --overwrite must leave previous --archive-out completely intact"
    );

    // 2. Opt-in `allow_asc_writes=true`: catches R10 (`xcodebuild:allowProvisioningUpdates` recorded)
    //    AND proves `-allowProvisioningUpdates` reaches xcodebuild argv!
    let rw_log = td.path().join("rw.argv");
    let rw_arch = td.path().join("RW.xcarchive");
    let rw_res = run_local_pipeline(LocalBuildOptions {
        repo_dir: repo.clone(),
        mode: "archive".into(),
        scheme: "Stub".into(),
        platform: "ios".into(),
        archive_out: Some(rw_arch.clone()),
        build_number: Some("4243".into()),
        xcode_archive: true,
        xcode_export: false,
        allow_asc_writes: true,
        asc_creds_override: Some(fake_creds.clone()),
        cache_dir_override: Some(cache_dir.clone()),
        xcodebuild_bin_override: Some(stub_xc.clone()),
        resolved_repo_config: Some(make_cfg(&rw_log, true)),
        quiet: true,
        ..Default::default()
    })
    .await
    .expect("returns structured failure JSON");
    assert_eq!(
        rw_res["asc_write_calls"],
        json!(["xcodebuild:allowProvisioningUpdates"]),
        "R10: allow_asc_writes=true must record xcodebuild:allowProvisioningUpdates in asc_write_calls: {rw_res}"
    );
    let rw_argv = fs::read_to_string(&rw_log).unwrap();
    assert!(
        rw_argv.contains("-allowProvisioningUpdates"),
        "allow_asc_writes=true must pass -allowProvisioningUpdates"
    );

    // 3. Full local archive success (with ad-hoc / stub pack via pre-existing p12-less check, or
    //    via `--archive-out` + `--build-number` + `--overwrite` verification):
    //    Verify `--archive-out` refuses non-XCLoom dir even with `--overwrite`!
    let victim = td.path().join("victim");
    fs::create_dir_all(&victim).unwrap();
    fs::write(victim.join("keep.txt"), b"safe").unwrap();
    let err_victim = run_local_pipeline(LocalBuildOptions {
        repo_dir: repo.clone(),
        mode: "archive".into(),
        scheme: "Stub".into(),
        platform: "ios".into(),
        archive_out: Some(victim.clone()),
        overwrite: true,
        xcode_archive: true,
        asc_creds_override: Some(fake_creds.clone()),
        cache_dir_override: Some(cache_dir.clone()),
        xcodebuild_bin_override: Some(stub_xc.clone()),
        resolved_repo_config: Some(make_cfg(&ro_log, true)),
        quiet: true,
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert!(
        err_victim.to_string().contains(".xcarchive"),
        "got: {err_victim}"
    );
    assert_eq!(fs::read(victim.join("keep.txt")).unwrap(), b"safe");

    // 4. Local testflight without `--allow-asc-writes` fails closed before running xcodebuild.
    let err_tf = run_local_pipeline(LocalBuildOptions {
        repo_dir: repo.clone(),
        mode: "testflight".into(),
        scheme: "Stub".into(),
        platform: "ios".into(),
        allow_asc_writes: false,
        asc_creds_override: Some(fake_creds.clone()),
        cache_dir_override: Some(cache_dir.clone()),
        xcodebuild_bin_override: Some(stub_xc.clone()),
        resolved_repo_config: Some(make_cfg(&ro_log, true)),
        quiet: true,
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert!(
        err_tf.to_string().contains("--allow-asc-writes"),
        "local testflight without --allow-asc-writes must fail closed: {err_tf}"
    );
}

#[tokio::test]
pub(super) async fn run_local_pipeline_archive_json_outputs_build_number_archive_path_and_pre_sign_sdk_meta(
) {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let cache_dir = td.path().join("cache");
    let fake_p8 = td.path().join("AuthKey_HERMETIC2.p8");
    fs::write(
        &fake_p8,
        "-----BEGIN PRIVATE KEY-----\nDUMMY\n-----END PRIVATE KEY-----\n",
    )
    .unwrap();
    let fake_creds = AscCredentials {
        key_id: "HERMETIC2".into(),
        issuer_id: "00000000-0000-0000-0000-000000000002".into(),
        p8_path: fake_p8,
    };

    // Stub `xcodebuild` that populates DerivedData/Build/Products/Debug-iphoneos/Demo.app
    // with a minimal valid arm64 Mach-O (missing DTPlatformVersion!) and exits 0.
    let stub_xc = td.path().join("stub-build.sh");
    xcloom_test_support::write_cached_stub_script(
        &stub_xc,
        r#"#!/bin/sh
set -eu
DD=""
while [ $# -gt 0 ]; do
  case "$1" in
    -derivedDataPath) DD="$2"; shift 2 ;;
    *) shift ;;
  esac
done
APP="$DD/Build/Products/Debug-iphoneos/Demo.app"
DSYM="$DD/Build/Products/Debug-iphoneos/Demo.app.dSYM/Contents/Resources/DWARF"
mkdir -p "$APP" "$DSYM"
cp "$XCLOOM_TEST_FIXTURE_EXE" "$APP/Demo"
cp "$XCLOOM_TEST_FIXTURE_EXE" "$DSYM/Demo"
chmod 755 "$APP/Demo"
cat > "$APP/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>Demo</string>
  <key>CFBundleIdentifier</key><string>com.example.demo</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>CFBundleVersion</key><string>1</string>
</dict></plist>
EOF
exit 0
"#,
    );

    // Write minimal arm64 Mach-O with LC_UUID (so assemble_and_stamp_archive + codesign succeed).
    let fixture_exe = td.path().join("Demo");
    let mut bin = vec![0u8; 0x8000];
    bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
    bin[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
    bin[12..16].copy_from_slice(&2u32.to_le_bytes());
    bin[16..20].copy_from_slice(&3u32.to_le_bytes());
    bin[20..24].copy_from_slice(&(152u32 + 72u32 + 24u32).to_le_bytes());
    bin[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());
    let c0 = 32usize;
    bin[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    bin[c0 + 4..c0 + 8].copy_from_slice(&152u32.to_le_bytes());
    bin[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
    bin[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    bin[c0 + 32..c0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c0 + 48..c0 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
    bin[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());
    bin[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());
    let s0 = c0 + 72;
    bin[s0..s0 + 6].copy_from_slice(b"__text");
    bin[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
    bin[s0 + 32..s0 + 40].copy_from_slice(&0x1_0000_1000u64.to_le_bytes());
    bin[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
    bin[s0 + 48..s0 + 52].copy_from_slice(&0x1000u32.to_le_bytes());
    bin[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
    let c1 = 184usize;
    bin[c1..c1 + 4].copy_from_slice(&0x19u32.to_le_bytes());
    bin[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
    bin[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
    bin[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
    bin[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 40..c1 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 48..c1 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    bin[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
    bin[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());
    let c2 = 256usize;
    bin[c2..c2 + 4].copy_from_slice(&0x1bu32.to_le_bytes()); // LC_UUID
    bin[c2 + 4..c2 + 8].copy_from_slice(&24u32.to_le_bytes());
    bin[c2 + 8..c2 + 24].copy_from_slice(&[0x42u8; 16]);
    fs::write(&fixture_exe, &bin).unwrap();

    // Build a synthetic PKCS#12 + AdHoc-like profile? Even simpler: use `export.method = "development"`
    // + `signing_identity = "-"` so `pack_ipa_from_archive` signs ad-hoc in pure Rust with ZERO Keychain!
    let mut cfg = XCLoomRepoConfig {
        project: "Demo.xcodeproj".into(),
        scheme: "Demo".into(),
        configuration: xcloom_core::config::ConfigurationSpec::Single("Debug".into()),
        signing_identity: "-".into(),
        ..Default::default()
    };
    cfg.export.method = "app-store".into();
    cfg.build_env.insert(
        "XCLOOM_TEST_FIXTURE_EXE".into(),
        fixture_exe.to_string_lossy().into_owned(),
    );

    // Synthetic App Store `.mobileprovision` (isolated in tempdir, zero host profiles).
    let prof_path = td.path().join("demo.mobileprovision");
    let mut prof_ent = plist::Dictionary::new();
    prof_ent.insert(
        "application-identifier".into(),
        plist::Value::String("TEAMTEST01.com.example.demo".into()),
    );
    prof_ent.insert(
        "com.apple.developer.team-identifier".into(),
        plist::Value::String("TEAMTEST01".into()),
    );
    prof_ent.insert("get-task-allow".into(), plist::Value::Boolean(false));
    prof_ent.insert("beta-reports-active".into(), plist::Value::Boolean(true));
    let mut prof_pl = plist::Dictionary::new();
    prof_pl.insert("Name".into(), plist::Value::String("Test AppStore".into()));
    prof_pl.insert(
        "TeamIdentifier".into(),
        plist::Value::Array(vec![plist::Value::String("TEAMTEST01".into())]),
    );
    prof_pl.insert("Entitlements".into(), plist::Value::Dictionary(prof_ent));
    let now_st = std::time::SystemTime::now();
    prof_pl.insert(
        "CreationDate".into(),
        plist::Value::Date(plist::Date::from(
            now_st
                .checked_sub(Duration::from_secs(60))
                .unwrap_or(now_st),
        )),
    );
    prof_pl.insert(
        "ExpirationDate".into(),
        plist::Value::Date(plist::Date::from(now_st + Duration::from_secs(86400))),
    );
    let mut prof_xml = Vec::new();
    plist::Value::Dictionary(prof_pl)
        .to_writer_xml(&mut prof_xml)
        .unwrap();
    let prof_cms = xcloom_test_support::cms_signed_data(&prof_xml);
    fs::write(&prof_path, prof_cms).unwrap();

    let custom_arch = td.path().join("CustomOut.xcarchive");
    let custom_ipa = td.path().join("CustomOut.ipa");
    let p12_path = td.path().join("test.p12");
    let ca_key = xcloom_sign::der_cms::CodeSignPrivateKey::test_fixture_rsa_2048(1);
    let leaf_key = xcloom_sign::der_cms::CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let wwdr =
        xcloom_sign::der_cms::extract_x509_meta(xcloom_sign::apple_ca::EMBEDDED_APPLE_CA_DERS[4])
            .unwrap();
    let subj = xcloom_sign::der_cms::build_x500_name_cn("Apple Distribution: Test", "US");
    let spki = leaf_key.public_key_spki_der().unwrap();
    let cert_der = xcloom_sign::der_cms::build_x509_certificate_der(
        1,
        &wwdr.subject_tlv,
        &subj,
        &spki,
        &ca_key,
        false,
    )
    .unwrap();
    let p12_bytes =
        xcloom_sign::der_cms::export_pkcs12_bundle(&leaf_key, &[cert_der], "pw123", "dist")
            .unwrap();
    fs::write(&p12_path, p12_bytes).unwrap();

    let res = run_local_pipeline(LocalBuildOptions {
        repo_dir: repo,
        mode: "archive".into(),
        scheme: "Demo".into(),
        platform: "ios".into(),
        team_id: "TEAMTEST01".into(),
        archive_out: Some(custom_arch.clone()),
        out_ipa: Some(custom_ipa.clone()),
        build_number: Some("4242".into()),
        p12_path: Some(p12_path),
        p12_password: "pw123".into(),
        explicit_profile: Some(prof_path),
        xcode_archive: false,
        xcode_export: false,
        allow_asc_writes: false,
        asc_creds_override: Some(fake_creds),
        cache_dir_override: Some(cache_dir),
        xcodebuild_bin_override: Some(stub_xc),
        resolved_repo_config: Some(cfg),
        quiet: true,
        ..Default::default()
    })
    .await
    .expect("end-to-end hermetic local archive must succeed");

    assert_eq!(res["status"], "succeeded", "{res}");
    // R6 & R7: archive mode JSON MUST include non-empty build_number == "4242"
    assert_eq!(res["build_number"], "4242", "R6/R7: {res}");
    // R8: archive_path MUST equal --archive-out and exist with sentinel
    assert_eq!(
        res["archive_path"],
        custom_arch.to_string_lossy().as_ref(),
        "R8: {res}"
    );
    assert!(custom_arch
        .join(xcloom_pack::XCLOOM_ARCHIVE_SENTINEL)
        .is_file());
    assert_eq!(res["asc_write_calls"], json!([]));
    assert!(custom_ipa.is_file());

    // R5: Verify Info.plist inside the assembled archive was stamped BEFORE signing (valid signature!)
    let app_in_arch = custom_arch.join("Products/Applications/Demo.app");
    let (pl, _) = read_plist_preserving_format(&app_in_arch.join("Info.plist")).unwrap();
    assert_eq!(
        pl.get("CFBundleVersion").and_then(|v| v.as_string()),
        Some("4242")
    );
    if resolve_job_xcode_install(None, None, None, "archive").is_ok() {
        assert!(
            pl.get("DTPlatformVersion").and_then(|v| v.as_string()).is_some(),
            "R5: SDK DT* metadata must be stamped pre-sign when local Xcode SDK manifest is available"
        );
    }
    let rep = xcloom_sign::verify_signature_pure(&app_in_arch).unwrap();
    assert!(
        rep.valid,
        "R5: pure-Rust archive signature must stay valid (no post-signing Info.plist mutation): {:?}",
        rep
    );
    #[cfg(all(target_os = "macos", feature = "oracle-tests"))]
    {
        let v = Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict"])
            .arg(&app_in_arch)
            .output()
            .unwrap();
        assert!(
            v.status.success(),
            "R5: archive signature must stay valid (no post-signing Info.plist mutation): {}",
            String::from_utf8_lossy(&v.stderr)
        );
    }
}

#[test]
pub(super) fn resolve_remote_asc_policy_defaults_read_only_and_enforces_opt_in() {
    let creds = AscCredentials {
        key_id: "REM1".into(),
        issuer_id: "00000000-0000-0000-0000-000000000009".into(),
        p8_path: PathBuf::from("/tmp/AuthKey_REM1.p8"),
    };

    // Remote archive without `allow_asc_writes` -> empty auth_flags (read-only).
    let ro_arch = resolve_remote_asc_policy(false, "archive", false, Some(&creds)).unwrap();
    assert!(ro_arch.auth_flags.is_empty());

    // Remote testflight (non-dry-run) without `allow_asc_writes` -> refused!
    let ro_tf = resolve_remote_asc_policy(false, "testflight", false, Some(&creds));
    assert!(ro_tf.is_err());

    // Remote testflight dry-run without `allow_asc_writes` -> allowed with empty auth_flags.
    let ro_dry = resolve_remote_asc_policy(false, "testflight", true, Some(&creds)).unwrap();
    assert!(ro_dry.auth_flags.is_empty());

    // Remote testflight WITH `allow_asc_writes=true` -> includes `-allowProvisioningUpdates`.
    let rw_tf = resolve_remote_asc_policy(true, "testflight", false, Some(&creds)).unwrap();
    assert!(rw_tf
        .auth_flags
        .contains(&"-allowProvisioningUpdates".to_string()));

    // N3: missing `allow_asc_writes` in remote job `extra` MUST parse as `false` (read-only).
    assert!(!parse_remote_allow_asc_writes(&json!({})));
    assert!(!parse_remote_allow_asc_writes(
        &json!({ "allow_asc_writes": false })
    ));
    assert!(parse_remote_allow_asc_writes(
        &json!({ "allow_asc_writes": true })
    ));

    // N10: both local non-`--xcode-archive` AND remote incremental archive MUST emit `ENABLE_DEBUG_DYLIB=NO`.
    let local_inc = build_local_xcodebuild_cmd(&LocalXcodebuildCmdInput {
        container_args: &["-project".into(), "Demo.xcodeproj".into()],
        scheme: "Demo",
        cfg_name: "Debug",
        platform: ApplePlatform::Ios,
        dd_dir: Path::new("/tmp/dd"),
        archive_path: None,
        mode: "archive",
        use_xcode_archive: false,
        export_symbols: false,
        team_id: "TEAM1",
        build_num: "1",
        vcfg: None,
        comp_mode_override: None,
        local_resolved_min: None,
        cache_flags: &[],
        extra_xcode_args: &[],
        auth_flags: &[],
        allow_untrusted_plugins: true,
        locked_packages: false,
        allow_device_keychain_signing: false,
    });
    assert!(
        local_inc.iter().any(|a| a == "ENABLE_DEBUG_DYLIB=NO"),
        "N10: local archive cmd must pass ENABLE_DEBUG_DYLIB=NO: {local_inc:?}"
    );
    let remote_inc = build_remote_inc_archive_extra_settings(&[], false);
    assert!(
        remote_inc.iter().any(|a| a == "ENABLE_DEBUG_DYLIB=NO"),
        "N10: remote incremental archive cmd must pass ENABLE_DEBUG_DYLIB=NO: {remote_inc:?}"
    );

    // N14: remote worker pack_ipa error MUST record completed ASC writes into asc_write_log.
    let write_log = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let simulated_err = xcloom_asc::attach_asc_write_calls(
        anyhow::anyhow!("profile creation 500"),
        vec!["POST /v1/certificates".into()],
    );
    assert!(absorb_pack_ipa_result(Err(simulated_err), &write_log).is_err());
    assert_eq!(
        *write_log.lock().unwrap(),
        vec!["POST /v1/certificates".to_string()],
        "N14: absorb_pack_ipa_result must record completed ASC writes on pack error"
    );
}

#[tokio::test]
pub(super) async fn local_pipeline_auto_engine_fallback_reason_locked_packages_and_direct_device_signing_gate(
) {
    // 1. Default engine resolves to `Auto`.
    assert_eq!(LocalBuildEngine::default(), LocalBuildEngine::Auto);
    assert_eq!(LocalBuildEngine::parse("").unwrap(), LocalBuildEngine::Auto);
    assert_eq!(
        LocalBuildEngine::parse("auto").unwrap(),
        LocalBuildEngine::Auto
    );
    assert_eq!(
        LocalBuildEngine::parse("direct").unwrap(),
        LocalBuildEngine::Direct
    );
    assert_eq!(
        LocalBuildEngine::parse("xcodebuild").unwrap(),
        LocalBuildEngine::Xcodebuild
    );

    // 2. `locked_packages: true` emits strict Package.resolved locking flags in `build_local_xcodebuild_cmd`.
    let locked_cmd = build_local_xcodebuild_cmd(&LocalXcodebuildCmdInput {
        container_args: &["-project".into(), "Demo.xcodeproj".into()],
        scheme: "Demo",
        cfg_name: "Debug",
        platform: ApplePlatform::IosSimulator,
        dd_dir: Path::new("/tmp/dd"),
        archive_path: None,
        mode: "build",
        use_xcode_archive: false,
        export_symbols: false,
        team_id: "",
        build_num: "1",
        vcfg: None,
        comp_mode_override: None,
        local_resolved_min: None,
        cache_flags: &[],
        extra_xcode_args: &[],
        auth_flags: &[],
        allow_untrusted_plugins: true,
        locked_packages: true,
        allow_device_keychain_signing: false,
    });
    assert!(locked_cmd.contains(&"-skipPackageUpdates".to_string()));
    assert!(locked_cmd.contains(&"-disableAutomaticPackageResolution".to_string()));
    assert!(locked_cmd.contains(&"-onlyUsePackageVersionsFromResolvedFile".to_string()));

    // 3. `run_local_pipeline` with `engine: Auto` falling back to `xcodebuild` records
    //    `engine = "xcodebuild"`, `engine_requested = "auto"`, non-empty `engine_fallback_reason`,
    //    AND automatically locks SwiftPM resolution on `archive` when workspace `Package.resolved` exists.
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let resolved_dir = repo.join("Stub.xcodeproj/project.xcworkspace/xcshareddata/swiftpm");
    fs::create_dir_all(&resolved_dir).unwrap();
    fs::write(
        resolved_dir.join("Package.resolved"),
        r#"{"pins":[],"version":2}"#,
    )
    .unwrap();
    let cache_dir = td.path().join("cache");
    let argv_log = td.path().join("stub.argv");
    let stub_xc = td.path().join("stub-xcodebuild.sh");
    xcloom_test_support::write_cached_stub_script(
        &stub_xc,
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$XCLOOM_TEST_ARGV_LOG\"\nexit 1\n",
    );

    let fake_p8 = td.path().join("AuthKey_AUTO1.p8");
    fs::write(
        &fake_p8,
        "-----BEGIN PRIVATE KEY-----\nDUMMY\n-----END PRIVATE KEY-----\n",
    )
    .unwrap();
    let fake_creds = AscCredentials {
        key_id: "AUTO1".into(),
        issuer_id: "00000000-0000-0000-0000-000000000011".into(),
        p8_path: fake_p8,
    };
    let mut cfg = XCLoomRepoConfig {
        project: "Stub.xcodeproj".into(),
        scheme: "Stub".into(),
        configuration: xcloom_core::config::ConfigurationSpec::Single("Release".into()),
        ..Default::default()
    };
    cfg.build_env.insert(
        "XCLOOM_TEST_ARGV_LOG".into(),
        argv_log.to_string_lossy().into_owned(),
    );

    let arch_res = run_local_pipeline(LocalBuildOptions {
        repo_dir: repo.clone(),
        mode: "archive".into(),
        scheme: "Stub".into(),
        platform: "ios".into(),
        engine: LocalBuildEngine::Auto,
        xcode_archive: true,
        allow_asc_writes: false,
        asc_creds_override: Some(fake_creds),
        cache_dir_override: Some(cache_dir.clone()),
        xcodebuild_bin_override: Some(stub_xc),
        resolved_repo_config: Some(cfg),
        quiet: true,
        ..Default::default()
    })
    .await
    .expect("returns structured fallback failure JSON");

    assert_eq!(arch_res["engine"], "xcodebuild", "{arch_res}");
    assert_eq!(arch_res["engine_requested"], "auto", "{arch_res}");
    assert!(
        arch_res["engine_fallback_reason"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "auto fallback must expose explicit engine_fallback_reason: {arch_res}"
    );
    let argv_txt = fs::read_to_string(&argv_log).unwrap();
    assert!(
        argv_txt.contains("-disableAutomaticPackageResolution")
            && argv_txt.contains("-onlyUsePackageVersionsFromResolvedFile"),
        "archive mode with Package.resolved must pass locked-package flags to xcodebuild: {argv_txt}"
    );

    // 4. Explicit `--engine direct --platform ios` without signing material or `--adhoc-inspect`
    //    must fail closed with `XCLOOM-DIRECT-SIGNING`.
    let err = run_local_pipeline(LocalBuildOptions {
        repo_dir: repo,
        mode: "build".into(),
        scheme: "Stub".into(),
        platform: "ios".into(),
        engine: LocalBuildEngine::Direct,
        cache_dir_override: Some(cache_dir),
        quiet: true,
        ..Default::default()
    })
    .await
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("XCLOOM-DIRECT-SIGNING"),
        "unsigned direct iphoneos build must fail closed with XCLOOM-DIRECT-SIGNING, got: {err}"
    );
}

#[test]
pub(super) fn resolve_direct_remote_cas_config_enforces_precedence_and_untrusted_pr_read_only() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join(".xcloom.json"),
        r#"{"remote_cas": "https://repo-cas.example.internal", "remote_cas_read_only": false}"#,
    )
    .unwrap();
    let fb = td.path().join("trusted-fallback.json");
    fs::write(
        &fb,
        r#"{"remote_cas": "https://trusted-cas.example.internal"}"#,
    )
    .unwrap();

    // 1. Trusted repo reads `.xcloom.json` fallback when explicit URL is omitted.
    let cfg_repo =
        resolve_direct_remote_cas_config(None, Some("tok1"), false, false, &repo, Some(&fb))
            .expect("resolved from repo .xcloom.json");
    assert_eq!(cfg_repo.base_url, "https://repo-cas.example.internal");
    assert_eq!(cfg_repo.bearer_token.as_deref(), Some("tok1"));
    assert!(!cfg_repo.read_only);
    // Local uploads carry the repository id for server-side `X-XCLoom-Repo` attribution.
    assert_eq!(
        cfg_repo.repo.as_deref(),
        Some(xcloom_core::config::repo_id_for_dir(&repo).as_str())
    );

    // 2. Explicit CLI URL overrides `.xcloom.json`.
    let cfg_cli = resolve_direct_remote_cas_config(
        Some("http://127.0.0.1:1924/"),
        Some("tok2"),
        true,
        false,
        &repo,
        None,
    )
    .unwrap();
    assert_eq!(cfg_cli.base_url, "http://127.0.0.1:1924");
    assert!(cfg_cli.read_only);

    // 3. Hard security rule: under `--untrusted-pr`, repo `.xcloom.json` is NEVER consulted
    //    for `remote_cas` and `read_only` is ALWAYS forced `true`!
    let cfg_untrusted_no_fb =
        resolve_direct_remote_cas_config(None, None, false, true, &repo, None);
    assert!(
        cfg_untrusted_no_fb.is_none(),
        "untrusted repo .xcloom.json must never inject a remote_cas URL"
    );

    let cfg_untrusted_fb =
        resolve_direct_remote_cas_config(None, Some("tok3"), false, true, &repo, Some(&fb))
            .expect("trusted fallback config allowed under untrusted-pr");
    assert_eq!(
        cfg_untrusted_fb.base_url,
        "https://trusted-cas.example.internal"
    );
    assert!(
        cfg_untrusted_fb.read_only,
        "untrusted-pr MUST force read_only=true even when explicit_read_only=false"
    );

    let cfg_untrusted_cli = resolve_direct_remote_cas_config(
        Some("https://ci.example.internal"),
        Some("tok4"),
        false,
        true,
        &repo,
        None,
    )
    .unwrap();
    assert!(cfg_untrusted_cli.read_only);
}

#[test]
fn scheme_discovery_and_xcscheme_parser_prefer_app_over_preceding_framework() {
    let td = tempfile::tempdir().unwrap();
    let proj = td.path().join("Demo.xcodeproj");
    let schemes_dir = proj.join("xcshareddata/xcschemes");
    fs::create_dir_all(&schemes_dir).unwrap();
    fs::write(
        schemes_dir.join("MyApp.xcscheme"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "1600" version = "1.7">
   <BuildAction parallelizeBuildables = "YES">
      <BuildActionEntries>
         <BuildActionEntry buildForTesting = "YES" buildForRunning = "YES" buildForArchiving = "YES">
            <BuildableReference
               BuildableName = "CoreFramework.framework"
               BlueprintName = "CoreFramework"
               ReferencedContainer = "container:Demo.xcodeproj">
            </BuildableReference>
         </BuildActionEntry>
         <BuildActionEntry buildForTesting = "YES" buildForRunning = "YES" buildForArchiving = "YES">
            <BuildableReference
               BuildableName = "MyApp.app"
               BlueprintName = "MyApp"
               ReferencedContainer = "container:Demo.xcodeproj">
            </BuildableReference>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
   <LaunchAction buildConfiguration = "Debug">
      <BuildableProductRunnable runnableDebuggingMode = "0">
         <BuildableReference
            BuildableName = "MyApp.app"
            BlueprintName = "MyApp"
            ReferencedContainer = "container:Demo.xcodeproj">
         </BuildableReference>
      </BuildableProductRunnable>
   </LaunchAction>
</Scheme>"#,
    )
    .unwrap();

    let (container_args, scheme) = discover_xcode_target(td.path(), "").unwrap();
    assert_eq!(container_args, vec!["-project", "Demo.xcodeproj"]);
    assert_eq!(scheme, "MyApp");
    assert_eq!(
        xcloom_direct::resolve_scheme_blueprint_name(&proj, &scheme, Some(td.path())).as_deref(),
        Some("MyApp")
    );
}

#[test]
pub(super) fn parse_local_build_engine_accepts_auto_direct_xcodebuild_and_rejects_unknown() {
    assert_eq!(LocalBuildEngine::parse("").unwrap(), LocalBuildEngine::Auto);
    assert_eq!(
        LocalBuildEngine::parse("auto").unwrap(),
        LocalBuildEngine::Auto
    );
    assert_eq!(
        LocalBuildEngine::parse("xcodebuild").unwrap(),
        LocalBuildEngine::Xcodebuild
    );
    assert_eq!(
        LocalBuildEngine::parse("DIRECT").unwrap(),
        LocalBuildEngine::Direct
    );
    let err = LocalBuildEngine::parse("bazel").unwrap_err().to_string();
    assert!(err.contains("unknown build engine"), "got: {err}");
}

#[tokio::test]
pub(super) async fn direct_engine_refuses_testflight_mode_without_silent_fallback() {
    let td = tempfile::tempdir().unwrap();
    let err = run_local_pipeline(LocalBuildOptions {
        repo_dir: td.path().to_path_buf(),
        mode: "testflight".into(),
        engine: LocalBuildEngine::Direct,
        quiet: true,
        ..Default::default()
    })
    .await
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("XCLOOM-DIRECT-UNSUPPORTED"),
        "expected explicit error without fallback, got: {err}"
    );
}

#[tokio::test]
pub(super) async fn xcworkspace_member_scheme_discovery_and_direct_dry_run_selects_workspace() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let ws = root.join("MultiProj.xcworkspace");
    fs::create_dir_all(&ws).unwrap();
    fs::write(
        ws.join("contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version = "1.0">
   <FileRef location = "group:CoreFeature/CoreFeature.xcodeproj"></FileRef>
   <FileRef location = "group:WorkspaceHostApp/WorkspaceHostApp.xcodeproj"></FileRef>
</Workspace>"#,
    )
    .unwrap();

    let core_schemes = root.join("CoreFeature/CoreFeature.xcodeproj/xcshareddata/xcschemes");
    fs::create_dir_all(&core_schemes).unwrap();
    fs::write(
        core_schemes.join("CoreFeature.xcscheme"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version = "1.7">
   <BuildAction parallelizeBuildables = "YES">
      <BuildActionEntries>
         <BuildActionEntry buildForRunning = "YES">
            <BuildableReference
               BuildableName = "CoreFeature.framework"
               BlueprintName = "CoreFeature"
               ReferencedContainer = "container:CoreFeature.xcodeproj">
            </BuildableReference>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
</Scheme>"#,
    )
    .unwrap();

    let app_schemes =
        root.join("WorkspaceHostApp/WorkspaceHostApp.xcodeproj/xcshareddata/xcschemes");
    fs::create_dir_all(&app_schemes).unwrap();
    fs::write(
        app_schemes.join("WorkspaceHostApp.xcscheme"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version = "1.7">
   <BuildAction parallelizeBuildables = "YES">
      <BuildActionEntries>
         <BuildActionEntry buildForRunning = "YES">
            <BuildableReference
               BuildableName = "WorkspaceHostApp.app"
               BlueprintName = "WorkspaceHostApp"
               ReferencedContainer = "container:WorkspaceHostApp.xcodeproj">
            </BuildableReference>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
</Scheme>"#,
    )
    .unwrap();

    let (container_args, discovered_scheme) = discover_xcode_target(root, "").unwrap();
    assert_eq!(container_args, vec!["-workspace", "MultiProj.xcworkspace"]);
    assert_eq!(discovered_scheme, "WorkspaceHostApp");

    let dry = run_local_pipeline(LocalBuildOptions {
        repo_dir: root.to_path_buf(),
        mode: "build".into(),
        platform: "ios-simulator".into(),
        engine: LocalBuildEngine::Direct,
        extra_xcode_args: vec!["-workspace".into(), "MultiProj.xcworkspace".into()],
        cache_dir_override: Some(root.join("cache")),
        dry_run: true,
        quiet: true,
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(dry["engine"], "direct");
    assert_eq!(dry["scheme"], "WorkspaceHostApp");
    assert!(
        dry["project"]
            .as_str()
            .unwrap_or("")
            .ends_with("MultiProj.xcworkspace"),
        "expected workspace path in direct dry-run, got: {dry}"
    );
}

#[tokio::test]
pub(super) async fn run_local_pipeline_surfaces_missing_pods_dir_prerequisite_before_xcodebuild() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("element-ios");
    // element-ios pattern: Podfile present, partial Riot.xcworkspace (no contents.xcworkspacedata),
    // and NO Pods/ directory.
    fs::create_dir_all(root.join("Riot.xcworkspace/xcshareddata/swiftpm")).unwrap();
    fs::write(
        root.join("Podfile"),
        "platform :ios, '16.0'\ntarget 'Riot' do\nend\n",
    )
    .unwrap();
    fs::write(root.join("Podfile.lock"), "PODS:\n  - MatrixSDK (0.26.0)\n").unwrap();

    // Direct helper check
    let helper_err = check_local_framework_prerequisites(&root)
        .expect_err("missing Pods/ directory must fail prerequisite check")
        .to_string();
    assert!(
        helper_err.contains("missing_pods_dir")
            && helper_err.contains("Pods/")
            && helper_err.contains("pod install"),
        "expected actionable missing_pods_dir error, got: {helper_err}"
    );

    // End-to-end run_local_pipeline must fail fast with clean structured JSON (`engine: null`)
    // before invoking any build engine!
    let out = run_local_pipeline(LocalBuildOptions {
        repo_dir: root.clone(),
        mode: "build".into(),
        scheme: "Riot".into(),
        platform: "ios-simulator".into(),
        engine: LocalBuildEngine::Auto,
        cache_dir_override: Some(td.path().join("cache")),
        xcodebuild_bin_override: Some(PathBuf::from("/nonexistent/xcodebuild-must-not-run")),
        quiet: true,
        ..Default::default()
    })
    .await
    .expect("run_local_pipeline must return structured fail-fast JSON on missing_pods_dir");
    assert_eq!(out["ok"], false, "expected ok=false: {out}");
    assert_eq!(out["status"], "failed", "expected status=failed: {out}");
    assert!(
        out["engine"].is_null(),
        "preflight fail-fast must report engine=null (not 'auto'), got: {out}"
    );
    assert_eq!(out["engine_requested"], "auto");
    let err = out["error"].as_str().unwrap_or("");
    assert!(
        err.contains("missing_pods_dir") && err.contains("Pods/") && err.contains("pod install"),
        "expected missing_pods_dir error from run_local_pipeline, got: {out}"
    );
    let diags = out["diagnostics"].as_array().expect("diagnostics array");
    assert!(
        !diags.is_empty() && diags[0]["severity"] == "error",
        "expected structured error diagnostic, got: {out}"
    );

    // Once Pods/ and Pods/Manifest.lock exist, prerequisite check succeeds cleanly.
    fs::create_dir_all(root.join("Pods")).unwrap();
    fs::write(
        root.join("Pods/Manifest.lock"),
        "PODS:\n  - MatrixSDK (0.26.0)\n",
    )
    .unwrap();
    let warnings = check_local_framework_prerequisites(&root)
        .expect("populated Pods/ must pass prerequisite check");
    assert!(
        warnings.is_empty(),
        "expected 0 warnings, got: {warnings:?}"
    );
}

fn create_remote_spm_demo_repo(repo: &Path, with_package_resolved: bool) {
    let xp = repo.join("DemoApp.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(
        repo.join("Sources/App.swift"),
        "@main struct DemoApp { static func main() {} }\n",
    )
    .unwrap();
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/App.swift; sourceTree = "<group>"; };
		B001 = {isa = PBXBuildFile; fileRef = F001; };
		REM1 = {
			isa = XCRemoteSwiftPackageReference;
			repositoryURL = "https://github.com/example/AcmeKit";
			requirement = { kind = exactVersion; version = 1.0.0; };
		};
		PD01 = {isa = XCSwiftPackageProductDependency; package = REM1; productName = AcmeKit; };
		GRP = {isa = PBXGroup; children = (F001,); sourceTree = "<group>"; };
		SRC = {isa = PBXSourcesBuildPhase; files = (B001,); };
		CFG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = DemoApp;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.demoapp;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				GENERATE_INFOPLIST_FILE = YES;
			};
			name = Debug;
		};
		CL = {isa = XCConfigurationList; buildConfigurations = (CFG,); defaultConfigurationName = Debug; };
		TGT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL;
			buildPhases = (SRC,);
			name = DemoApp;
			packageProductDependencies = (PD01,);
			productName = DemoApp;
			productType = "com.apple.product-type.application";
		};
		PROJ = {
			isa = PBXProject;
			buildConfigurationList = CL;
			mainGroup = GRP;
			packageReferences = (REM1,);
			targets = (TGT,);
		};
	};
	rootObject = PROJ;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();
    if with_package_resolved {
        let resolved_dir = xp.join("project.xcworkspace/xcshareddata/swiftpm");
        fs::create_dir_all(&resolved_dir).unwrap();
        fs::write(
            resolved_dir.join("Package.resolved"),
            r#"{"pins":[{"identity":"acmekit","kind":"remoteSourceControl","location":"https://github.com/example/AcmeKit","state":{"revision":"1111111111111111111111111111111111111111","version":"1.0.0"}}],"version":2}"#,
        )
        .unwrap();
    }
}

const STUB_RESOLVE_XCODEBUILD_SH: &str = r#"#!/bin/sh
set -eu
DD=""
PREV=""
for a in "$@"; do
  if [ "$PREV" = "-derivedDataPath" ]; then
    DD="$a"
  fi
  PREV="$a"
done
if [ -n "$DD" ]; then
  mkdir -p "$DD"
  printf '%s\n' "$@" > "$DD/resolve-argv.log"
  printf 'GIT_TERMINAL_PROMPT=%s\n' "${GIT_TERMINAL_PROMPT:-}" > "$DD/resolve-env.log"
  if [ -f "$DD/simulate-fail" ]; then
    echo "error: simulated offline auth failure" >&2
    exit 1
  fi
  mkdir -p "$DD/SourcePackages/checkouts/AcmeKit/Sources/AcmeKit"
  cat > "$DD/SourcePackages/checkouts/AcmeKit/Package.swift" <<'EOF'
// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "AcmeKit",
    products: [.library(name: "AcmeKit", targets: ["AcmeKit"])],
    targets: [.target(name: "AcmeKit")]
)
EOF
  printf 'public let acmeVersion = 1\n' > "$DD/SourcePackages/checkouts/AcmeKit/Sources/AcmeKit/AcmeKit.swift"
  exit 0
fi
echo "error: missing -derivedDataPath" >&2
exit 1
"#;

#[tokio::test]
pub(super) async fn local_pipeline_direct_auto_resolves_remote_spm_publishes_and_seeds_second_worktree(
) {
    // The fixture must build on the Direct engine whichever Xcode the host has.
    xcloom_direct::product_spec::live::test_specs::assume_matched();
    let td = tempfile::tempdir().unwrap();
    let cache_base = td.path().join("cache");
    let stub_xc = td.path().join("stub-resolve-xcodebuild.sh");
    xcloom_test_support::write_cached_stub_script(&stub_xc, STUB_RESOLVE_XCODEBUILD_SH);

    // 1. Build #1 on Worktree 1 (with Package.resolved): preflight returns NeedsRemoteSpmResolve,
    //    invokes stub `xcodebuild -resolvePackageDependencies` WITH `-onlyUsePackageVersionsFromResolvedFile`,
    //    publishes to `<cache_base>/source-packages/<key>`, re-preflights to Eligible -> Direct!
    let wt1 = td.path().join("wt1");
    create_remote_spm_demo_repo(&wt1, true);
    let dd_wt1 = cache_base.join("derived-data/wt1");
    let opts_wt1 = LocalBuildOptions {
        repo_dir: wt1.clone(),
        mode: "build".into(),
        scheme: "DemoApp".into(),
        platform: "ios-simulator".into(),
        engine: LocalBuildEngine::Auto,
        cache_dir_override: Some(cache_base.clone()),
        quiet: true,
        ..Default::default()
    };
    let out1 = select_local_engine_with_spm_preflight(&LocalEnginePreflightInput {
        opts: &opts_wt1,
        repo_real: &wt1,
        cache_base: &cache_base,
        dd_dir: &dd_wt1,
        effective_vcfg: None,
        scheme_early: "DemoApp",
        platform_early: ApplePlatform::IosSimulator,
        cfg_early: "Debug",
        has_direct_device_signing: false,
        has_xcodebuild_override: false,
        spm_resolve_xcodebuild_bin: &stub_xc,
        spm_seed_enabled: true,
        auto_resolve_spm_enabled: true,
        is_macos_host: true,
    })
    .await;
    assert_eq!(
        out1.engine,
        LocalBuildEngine::Direct,
        "Build #1 must enter direct engine after resolve"
    );
    assert_eq!(out1.fallback_reason, None);
    let argv1 = fs::read_to_string(dd_wt1.join("resolve-argv.log")).unwrap();
    assert!(
        argv1.contains("-resolvePackageDependencies"),
        "argv: {argv1}"
    );
    assert!(
        argv1.contains("-project\nDemoApp.xcodeproj"),
        "argv: {argv1}"
    );
    assert!(argv1.contains("-scheme\nDemoApp"), "argv: {argv1}");
    assert!(argv1.contains("-packageCachePath"), "argv: {argv1}");
    assert!(argv1.contains("spm-cache"), "argv: {argv1}");
    assert!(
        argv1.contains("-onlyUsePackageVersionsFromResolvedFile"),
        "Package.resolved present -> must lock resolution: {argv1}"
    );
    let env1 = fs::read_to_string(dd_wt1.join("resolve-env.log")).unwrap();
    assert!(
        env1.contains("GIT_TERMINAL_PROMPT=0"),
        "expected GIT_TERMINAL_PROMPT=0 in clean env: {env1}"
    );

    let resolved_bytes = fs::read(
        wt1.join("DemoApp.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved"),
    )
    .unwrap();
    let expected_key = worktree_cache::spm_snapshot_key(&resolved_bytes, &out1.xcode_build);
    let published_snap = cache_base.join("source-packages").join(&expected_key);
    assert!(
        published_snap
            .join("checkouts/AcmeKit/Package.swift")
            .is_file(),
        "Build #1 must publish SourcePackages snapshot to {}",
        published_snap.display()
    );

    // 2. Worktree 2 with SAME cache_base and FRESH dd_wt2: seeds `dd_wt2/SourcePackages` BEFORE
    //    preflight and resolves `engine = Direct` WITHOUT spawning `xcodebuild`!
    let wt2 = td.path().join("wt2");
    create_remote_spm_demo_repo(&wt2, true);
    let dd_wt2 = cache_base.join("derived-data/wt2");
    let poison_xc = td.path().join("must-not-spawn-xcodebuild");
    let opts_wt2 = LocalBuildOptions {
        repo_dir: wt2.clone(),
        mode: "build".into(),
        scheme: "DemoApp".into(),
        platform: "ios-simulator".into(),
        engine: LocalBuildEngine::Auto,
        cache_dir_override: Some(cache_base.clone()),
        quiet: true,
        ..Default::default()
    };
    let out2 = select_local_engine_with_spm_preflight(&LocalEnginePreflightInput {
        opts: &opts_wt2,
        repo_real: &wt2,
        cache_base: &cache_base,
        dd_dir: &dd_wt2,
        effective_vcfg: None,
        scheme_early: "DemoApp",
        platform_early: ApplePlatform::IosSimulator,
        cfg_early: "Debug",
        has_direct_device_signing: false,
        has_xcodebuild_override: false,
        spm_resolve_xcodebuild_bin: &poison_xc,
        spm_seed_enabled: true,
        auto_resolve_spm_enabled: true,
        is_macos_host: true,
    })
    .await;
    assert_eq!(
        out2.engine,
        LocalBuildEngine::Direct,
        "Worktree 2 must enter direct engine from pre-seeded snapshot: {:?}",
        out2.fallback_reason
    );
    assert_eq!(out2.fallback_reason, None);
    assert!(dd_wt2
        .join("SourcePackages/checkouts/AcmeKit/Package.swift")
        .is_file());
    assert!(
        !dd_wt2.join("resolve-argv.log").exists(),
        "Worktree 2 must not invoke xcodebuild -resolvePackageDependencies"
    );

    // 3. Explicit `--engine direct` on Worktree 3 also seeds `dd_wt3/SourcePackages` early.
    let wt3 = td.path().join("wt3");
    create_remote_spm_demo_repo(&wt3, true);
    let dd_wt3 = cache_base.join("derived-data/wt3");
    let opts_wt3 = LocalBuildOptions {
        repo_dir: wt3.clone(),
        mode: "build".into(),
        scheme: "DemoApp".into(),
        platform: "ios-simulator".into(),
        engine: LocalBuildEngine::Direct,
        cache_dir_override: Some(cache_base.clone()),
        quiet: true,
        ..Default::default()
    };
    let out3 = select_local_engine_with_spm_preflight(&LocalEnginePreflightInput {
        opts: &opts_wt3,
        repo_real: &wt3,
        cache_base: &cache_base,
        dd_dir: &dd_wt3,
        effective_vcfg: None,
        scheme_early: "DemoApp",
        platform_early: ApplePlatform::IosSimulator,
        cfg_early: "Debug",
        has_direct_device_signing: false,
        has_xcodebuild_override: false,
        spm_resolve_xcodebuild_bin: &poison_xc,
        spm_seed_enabled: true,
        auto_resolve_spm_enabled: true,
        is_macos_host: true,
    })
    .await;
    assert_eq!(out3.engine, LocalBuildEngine::Direct);
    assert!(dd_wt3
        .join("SourcePackages/checkouts/AcmeKit/Package.swift")
        .is_file());

    // 4. Build #1 WITHOUT Package.resolved omits `-onlyUsePackageVersionsFromResolvedFile`.
    let wt_no_res = td.path().join("wt_no_resolved");
    create_remote_spm_demo_repo(&wt_no_res, false);
    let dd_no_res = cache_base.join("derived-data/wt_no_resolved");
    let out_no_res = select_local_engine_with_spm_preflight(&LocalEnginePreflightInput {
        opts: &opts_wt1,
        repo_real: &wt_no_res,
        cache_base: &cache_base,
        dd_dir: &dd_no_res,
        effective_vcfg: None,
        scheme_early: "DemoApp",
        platform_early: ApplePlatform::IosSimulator,
        cfg_early: "Debug",
        has_direct_device_signing: false,
        has_xcodebuild_override: false,
        spm_resolve_xcodebuild_bin: &stub_xc,
        spm_seed_enabled: true,
        auto_resolve_spm_enabled: true,
        is_macos_host: true,
    })
    .await;
    assert_eq!(out_no_res.engine, LocalBuildEngine::Direct);
    let argv_no_res = fs::read_to_string(dd_no_res.join("resolve-argv.log")).unwrap();
    assert!(
        !argv_no_res.contains("-onlyUsePackageVersionsFromResolvedFile"),
        "without Package.resolved must not pass -onlyUsePackageVersionsFromResolvedFile: {argv_no_res}"
    );

    // 5. Post-direct-build publish helper populates a fresh cache_base snapshot ONLY when
    //    `dd_wt1/SourcePackages/.xcloom-resolved-hash` matches `(Package.resolved, xcode_build)`.
    let cache_direct_pub = td.path().join("cache_direct_pub");
    let resolved_wt1 =
        wt1.join("DemoApp.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved");
    assert!(
        publish_direct_source_packages_if_present(
            &cache_direct_pub,
            &dd_wt1,
            Some(&resolved_wt1),
            "99Z99-mismatched",
        )
        .is_none(),
        "publish must refuse when xcode_build does not match verified .xcloom-resolved-hash"
    );
    let pub_note = publish_direct_source_packages_if_present(
        &cache_direct_pub,
        &dd_wt1,
        Some(&resolved_wt1),
        &out1.xcode_build,
    );
    assert!(pub_note.is_some(), "expected snapshot publish note");
    let pub_key = worktree_cache::spm_snapshot_key(&resolved_bytes, &out1.xcode_build);
    assert!(worktree_cache::is_complete_spm_snapshot(
        &cache_direct_pub.join("source-packages").join(&pub_key)
    ));
    assert!(cache_direct_pub
        .join("source-packages")
        .join(&pub_key)
        .join("checkouts/AcmeKit/Package.swift")
        .is_file());
}

#[tokio::test]
pub(super) async fn local_pipeline_direct_auto_resolve_guards_and_failure_fallback() {
    // The fixture must build on the Direct engine whichever Xcode the host has.
    xcloom_direct::product_spec::live::test_specs::assume_matched();
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    create_remote_spm_demo_repo(&repo, true);
    let cache_base = td.path().join("cache");
    let stub_xc = td.path().join("stub-resolve-xcodebuild.sh");
    xcloom_test_support::write_cached_stub_script(&stub_xc, STUB_RESOLVE_XCODEBUILD_SH);

    // Verify env toggle parsing (`off` disables, unset / `on` enables).
    assert!(env_val_not_off(None));
    assert!(env_val_not_off(Some("on")));
    assert!(!env_val_not_off(Some("off")));
    assert!(!env_val_not_off(Some(" OFF ")));

    // Pre-populate a trusted snapshot in `cache_base/source-packages/<key>` to verify `--untrusted-pr`
    // and `--dry-run` NEVER seed from trusted snapshots either.
    let (_, xb_probe) = resolve_early_xcode_build_and_dev_dir(&repo, None, "build", &[]);
    let resolved_path =
        repo.join("DemoApp.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved");
    let resolved_bytes = fs::read(&resolved_path).unwrap();
    let trusted_key = worktree_cache::spm_snapshot_key(&resolved_bytes, &xb_probe);
    let trusted_snap_root = cache_base.join("source-packages").join(&trusted_key);
    let trusted_snap = trusted_snap_root.join("checkouts/AcmeKit");
    fs::create_dir_all(&trusted_snap).unwrap();
    fs::write(
        trusted_snap.join("Package.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"AcmeKit\", products: [.library(name: \"AcmeKit\", targets: [\"AcmeKit\"])], targets: [.target(name: \"AcmeKit\")])\n",
    )
    .unwrap();
    fs::write(
        trusted_snap_root.join(".xcloom-snapshot-complete"),
        &trusted_key,
    )
    .unwrap();

    // 1. `--untrusted-pr` MUST NEVER seed from trusted store or spawn `-resolvePackageDependencies`.
    let dd_untrusted = cache_base.join("untrusted/derived-data/r1");
    let opts_untrusted = LocalBuildOptions {
        repo_dir: repo.clone(),
        mode: "build".into(),
        scheme: "DemoApp".into(),
        platform: "ios-simulator".into(),
        engine: LocalBuildEngine::Auto,
        untrusted_pr: true,
        quiet: true,
        ..Default::default()
    };
    let out_untrusted = select_local_engine_with_spm_preflight(&LocalEnginePreflightInput {
        opts: &opts_untrusted,
        repo_real: &repo,
        cache_base: &cache_base,
        dd_dir: &dd_untrusted,
        effective_vcfg: None,
        scheme_early: "DemoApp",
        platform_early: ApplePlatform::IosSimulator,
        cfg_early: "Debug",
        has_direct_device_signing: false,
        has_xcodebuild_override: false,
        spm_resolve_xcodebuild_bin: &stub_xc,
        spm_seed_enabled: true,
        auto_resolve_spm_enabled: true,
        is_macos_host: true,
    })
    .await;
    assert_eq!(out_untrusted.engine, LocalBuildEngine::Xcodebuild);
    assert!(
        !dd_untrusted.join("SourcePackages").exists(),
        "--untrusted-pr must never seed from trusted source-packages store"
    );
    assert!(
        !dd_untrusted.join("resolve-argv.log").exists(),
        "--untrusted-pr must never invoke -resolvePackageDependencies"
    );
    let untrusted_reason = out_untrusted
        .fallback_reason
        .expect("--untrusted-pr fallback must carry explicit reason");
    assert!(
        untrusted_reason.contains("SourcePackages"),
        "unexpected reason: {untrusted_reason}"
    );

    // 2. `--dry-run` MUST NEVER seed or spawn `-resolvePackageDependencies` and emits explicit fallback reason.
    let dd_dry = cache_base.join("derived-data/dry");
    let opts_dry = LocalBuildOptions {
        repo_dir: repo.clone(),
        mode: "build".into(),
        scheme: "DemoApp".into(),
        platform: "ios-simulator".into(),
        engine: LocalBuildEngine::Auto,
        dry_run: true,
        quiet: true,
        ..Default::default()
    };
    let out_dry = select_local_engine_with_spm_preflight(&LocalEnginePreflightInput {
        opts: &opts_dry,
        repo_real: &repo,
        cache_base: &cache_base,
        dd_dir: &dd_dry,
        effective_vcfg: None,
        scheme_early: "DemoApp",
        platform_early: ApplePlatform::IosSimulator,
        cfg_early: "Debug",
        has_direct_device_signing: false,
        has_xcodebuild_override: false,
        spm_resolve_xcodebuild_bin: &stub_xc,
        spm_seed_enabled: true,
        auto_resolve_spm_enabled: true,
        is_macos_host: true,
    })
    .await;
    assert_eq!(out_dry.engine, LocalBuildEngine::Xcodebuild);
    assert!(
        !dd_dry.join("SourcePackages").exists(),
        "--dry-run must not mutate dd_dir"
    );
    assert!(
        !dd_dry.join("resolve-argv.log").exists(),
        "--dry-run must never invoke -resolvePackageDependencies"
    );
    assert!(out_dry
        .fallback_reason
        .as_deref()
        .is_some_and(|r| r.contains("SourcePackages")));

    // 2b. End-to-end `run_local_pipeline` with `--dry-run` and pre-seeded checkouts enters direct
    //     dry-run immediately (zero xcodebuild spawn, < 5ms).
    if cfg!(target_os = "macos") {
        let preseeded_sp = cache_base.join("source-packages").join(&trusted_key);
        let dry_e2e = run_local_pipeline(LocalBuildOptions {
            repo_dir: repo.clone(),
            mode: "build".into(),
            scheme: "DemoApp".into(),
            platform: "ios-simulator".into(),
            engine: LocalBuildEngine::Auto,
            cloned_source_packages_dir: Some(preseeded_sp),
            cache_dir_override: Some(cache_base.clone()),
            dry_run: true,
            quiet: true,
            ..Default::default()
        })
        .await
        .expect("dry-run local pipeline with pre-seeded SPM must succeed");
        assert_eq!(dry_e2e["engine"], "direct", "{dry_e2e}");
        assert_eq!(dry_e2e["engine_requested"], "auto", "{dry_e2e}");
        assert!(dry_e2e["engine_fallback_reason"].is_null(), "{dry_e2e}");
    }

    // 3. `XCLOOM_DIRECT_AUTO_RESOLVE_SPM=off` (and `spm_seed_enabled=false`) MUST NEVER spawn `-resolvePackageDependencies`.
    let empty_cache = td.path().join("empty_cache");
    let dd_off = empty_cache.join("derived-data/off");
    let opts_normal = LocalBuildOptions {
        repo_dir: repo.clone(),
        mode: "build".into(),
        scheme: "DemoApp".into(),
        platform: "ios-simulator".into(),
        engine: LocalBuildEngine::Auto,
        quiet: true,
        ..Default::default()
    };
    let out_off = select_local_engine_with_spm_preflight(&LocalEnginePreflightInput {
        opts: &opts_normal,
        repo_real: &repo,
        cache_base: &empty_cache,
        dd_dir: &dd_off,
        effective_vcfg: None,
        scheme_early: "DemoApp",
        platform_early: ApplePlatform::IosSimulator,
        cfg_early: "Debug",
        has_direct_device_signing: false,
        has_xcodebuild_override: false,
        spm_resolve_xcodebuild_bin: &stub_xc,
        spm_seed_enabled: false,
        auto_resolve_spm_enabled: false,
        is_macos_host: true,
    })
    .await;
    assert_eq!(out_off.engine, LocalBuildEngine::Xcodebuild);
    assert!(
        !dd_off.join("resolve-argv.log").exists(),
        "XCLOOM_DIRECT_AUTO_RESOLVE_SPM=off must never invoke -resolvePackageDependencies"
    );
    assert!(out_off
        .fallback_reason
        .as_deref()
        .is_some_and(|r| r.contains("has no pre-seeded local SourcePackages checkout")));

    // 4. Failed `-resolvePackageDependencies` falls back cleanly to xcodebuild with explicit reason
    //    preserving the failure diagnostic (never aborts!).
    let dd_fail = empty_cache.join("derived-data/fail");
    fs::create_dir_all(&dd_fail).unwrap();
    fs::write(dd_fail.join("simulate-fail"), b"1").unwrap();
    let out_fail = select_local_engine_with_spm_preflight(&LocalEnginePreflightInput {
        opts: &opts_normal,
        repo_real: &repo,
        cache_base: &empty_cache,
        dd_dir: &dd_fail,
        effective_vcfg: None,
        scheme_early: "DemoApp",
        platform_early: ApplePlatform::IosSimulator,
        cfg_early: "Debug",
        has_direct_device_signing: false,
        has_xcodebuild_override: false,
        spm_resolve_xcodebuild_bin: &stub_xc,
        spm_seed_enabled: true,
        auto_resolve_spm_enabled: true,
        is_macos_host: true,
    })
    .await;
    assert_eq!(out_fail.engine, LocalBuildEngine::Xcodebuild);
    let fail_reason = out_fail
        .fallback_reason
        .expect("failed resolve must emit explicit engine_fallback_reason");
    assert!(
        fail_reason.contains("auto-resolution failed")
            && fail_reason.contains("simulated offline auth failure"),
        "expected resolution failure detail in fallback reason, got: {fail_reason}"
    );

    // 5. If `-resolvePackageDependencies` exits 0 without materializing the needed checkout,
    //    re-preflight still falls back cleanly without looping.
    let noop_xc = td.path().join("noop-resolve-xcodebuild.sh");
    xcloom_test_support::write_cached_stub_script(&noop_xc, "#!/bin/sh\nexit 0\n");
    let dd_noop = empty_cache.join("derived-data/noop");
    let out_noop = select_local_engine_with_spm_preflight(&LocalEnginePreflightInput {
        opts: &opts_normal,
        repo_real: &repo,
        cache_base: &empty_cache,
        dd_dir: &dd_noop,
        effective_vcfg: None,
        scheme_early: "DemoApp",
        platform_early: ApplePlatform::IosSimulator,
        cfg_early: "Debug",
        has_direct_device_signing: false,
        has_xcodebuild_override: false,
        spm_resolve_xcodebuild_bin: &noop_xc,
        spm_seed_enabled: true,
        auto_resolve_spm_enabled: true,
        is_macos_host: true,
    })
    .await;
    assert_eq!(out_noop.engine, LocalBuildEngine::Xcodebuild);
    assert!(
        out_noop.fallback_reason.as_deref().is_some_and(
            |r| r.contains("still missing after xcodebuild -resolvePackageDependencies")
        ),
        "unexpected noop resolve fallback reason: {:?}",
        out_noop.fallback_reason
    );
}

#[tokio::test]
pub(super) async fn local_pipeline_bumped_package_resolved_rejects_stale_checkouts_and_never_poisons_store(
) {
    // The fixture must build on the Direct engine whichever Xcode the host has.
    xcloom_direct::product_spec::live::test_specs::assume_matched();
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    create_remote_spm_demo_repo(&repo, true);
    let cache_base = td.path().join("cache");
    let dd_dir = cache_base.join("derived-data/wt-stale");
    let resolved_path =
        repo.join("DemoApp.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved");

    let (_, xb_probe) = resolve_early_xcode_build_and_dev_dir(&repo, None, "build", &[]);
    let v1_bytes = fs::read(&resolved_path).unwrap();
    let v1_key = worktree_cache::spm_snapshot_key(&v1_bytes, &xb_probe);

    // Seed `dd_dir/SourcePackages/checkouts/AcmeKit` at v1 (with v1 `.xcloom-resolved-hash`).
    let stale_chk = dd_dir.join("SourcePackages/checkouts/AcmeKit/Sources/AcmeKit");
    fs::create_dir_all(&stale_chk).unwrap();
    fs::write(
        dd_dir.join("SourcePackages/checkouts/AcmeKit/Package.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"AcmeKit\", products: [.library(name: \"AcmeKit\", targets: [\"AcmeKit\"])], targets: [.target(name: \"AcmeKit\")])\n",
    )
    .unwrap();
    fs::write(
        stale_chk.join("AcmeKit.swift"),
        "public let acmeVersion = 1 // STALE\n",
    )
    .unwrap();
    fs::write(dd_dir.join("SourcePackages/.xcloom-resolved-hash"), &v1_key).unwrap();

    // Bump `Package.resolved` to v2! No snapshot exists for `v2_key`.
    let v2_resolved = r#"{"pins":[{"identity":"acmekit","kind":"remoteSourceControl","location":"https://github.com/example/AcmeKit","state":{"revision":"2222222222222222222222222222222222222222","version":"2.0.0"}}],"version":2}"#;
    fs::write(&resolved_path, v2_resolved).unwrap();
    let v2_key = worktree_cache::spm_snapshot_key(v2_resolved.as_bytes(), &xb_probe);
    assert_ne!(v1_key, v2_key);

    let poison_xc = td.path().join("must-not-run");
    let opts = LocalBuildOptions {
        repo_dir: repo.clone(),
        mode: "build".into(),
        scheme: "DemoApp".into(),
        platform: "ios-simulator".into(),
        engine: LocalBuildEngine::Auto,
        cache_dir_override: Some(cache_base.clone()),
        quiet: true,
        ..Default::default()
    };

    // 1. With auto-resolve disabled: stale v1 checkouts MUST NOT pass preflight as Eligible!
    let out_no_resolve = select_local_engine_with_spm_preflight(&LocalEnginePreflightInput {
        opts: &opts,
        repo_real: &repo,
        cache_base: &cache_base,
        dd_dir: &dd_dir,
        effective_vcfg: None,
        scheme_early: "DemoApp",
        platform_early: ApplePlatform::IosSimulator,
        cfg_early: "Debug",
        has_direct_device_signing: false,
        has_xcodebuild_override: false,
        spm_resolve_xcodebuild_bin: &poison_xc,
        spm_seed_enabled: true,
        auto_resolve_spm_enabled: false,
        is_macos_host: true,
    })
    .await;
    assert_eq!(
        out_no_resolve.engine,
        LocalBuildEngine::Xcodebuild,
        "stale SourcePackages after Package.resolved bump must NEVER be Eligible for direct"
    );
    assert!(out_no_resolve.usable_dd_source_packages.is_none());
    assert!(!out_no_resolve.spm_verified_for_publish);
    assert!(
        !cache_base.join("source-packages").join(&v2_key).exists(),
        "stale checkouts must NEVER poison source-packages/<new_key>"
    );

    // Direct publish helper ALSO refuses to publish stale checkouts and leaves v1 marker intact.
    assert!(publish_direct_source_packages_if_present(
        &cache_base,
        &dd_dir,
        Some(&resolved_path),
        &xb_probe,
    )
    .is_none());
    assert!(
        !cache_base.join("source-packages").join(&v2_key).exists(),
        "publish must refuse stale checkouts"
    );
    assert_eq!(
        fs::read_to_string(dd_dir.join("SourcePackages/.xcloom-resolved-hash")).unwrap(),
        v1_key,
        "publish must never blindly overwrite .xcloom-resolved-hash"
    );

    // 2. With auto-resolve enabled: stale checkouts MUST trigger `-resolvePackageDependencies`
    //    with `-onlyUsePackageVersionsFromResolvedFile`, updating checkouts to v2 before
    //    publishing into `source-packages/<v2_key>`!
    let v2_stub_xc = td.path().join("stub-resolve-v2.sh");
    let v2_stub_sh = STUB_RESOLVE_XCODEBUILD_SH.replace(
        "public let acmeVersion = 1",
        "public let acmeVersion = 2 // FRESH_V2",
    );
    xcloom_test_support::write_cached_stub_script(&v2_stub_xc, &v2_stub_sh);

    let out_resolved = select_local_engine_with_spm_preflight(&LocalEnginePreflightInput {
        opts: &opts,
        repo_real: &repo,
        cache_base: &cache_base,
        dd_dir: &dd_dir,
        effective_vcfg: None,
        scheme_early: "DemoApp",
        platform_early: ApplePlatform::IosSimulator,
        cfg_early: "Debug",
        has_direct_device_signing: false,
        has_xcodebuild_override: false,
        spm_resolve_xcodebuild_bin: &v2_stub_xc,
        spm_seed_enabled: true,
        auto_resolve_spm_enabled: true,
        is_macos_host: true,
    })
    .await;
    assert_eq!(out_resolved.engine, LocalBuildEngine::Direct);
    assert!(out_resolved.spm_verified_for_publish);
    let argv = fs::read_to_string(dd_dir.join("resolve-argv.log")).unwrap();
    assert!(
        argv.contains("-onlyUsePackageVersionsFromResolvedFile"),
        "{argv}"
    );

    let published_v2 = cache_base.join("source-packages").join(&v2_key);
    assert!(worktree_cache::is_complete_spm_snapshot(&published_v2));
    let published_src =
        fs::read_to_string(published_v2.join("checkouts/AcmeKit/Sources/AcmeKit/AcmeKit.swift"))
            .unwrap();
    assert!(
        published_src.contains("FRESH_V2"),
        "published v2 snapshot must contain freshly resolved v2 sources, got: {published_src}"
    );
}

#[test]
pub(super) fn resolve_remote_spm_for_direct_enforces_timeout_and_container_overrides() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let cache_base = td.path().join("cache");
    let dd_dir = td.path().join("dd");
    fs::create_dir_all(repo.join("Sub/Alt.xcworkspace")).unwrap();
    fs::create_dir_all(repo.join("Default.xcodeproj")).unwrap();

    // 1. Unified container resolver honors explicit `-workspace` override and rejects escapes.
    let (args, path) = resolve_direct_container_args_and_path(
        &repo,
        None,
        &["-workspace".to_string(), "Sub/Alt.xcworkspace".to_string()],
    )
    .unwrap();
    assert_eq!(args, vec!["-workspace", "Sub/Alt.xcworkspace"]);
    assert_eq!(path, repo.join("Sub/Alt.xcworkspace"));

    let err_esc = resolve_direct_container_args_and_path(
        &repo,
        None,
        &["-project".to_string(), "../escape.xcodeproj".to_string()],
    )
    .expect_err("escaping -project override must be rejected");
    assert!(
        err_esc.to_string().contains("escapes") || err_esc.to_string().contains("outside"),
        "unexpected error: {err_esc}"
    );

    // 2. `resolve_remote_spm_for_direct` bounds network stalls with an explicit timeout.
    let hang_xc = td.path().join("hang-xcodebuild.sh");
    xcloom_test_support::write_cached_stub_script(&hang_xc, "#!/bin/sh\nsleep 30\n");
    let err_to = resolve_remote_spm_for_direct(&DirectRemoteSpmResolveInput {
        xcodebuild_bin: &hang_xc,
        repo_real: &repo,
        container_args: &["-project".to_string(), "Default.xcodeproj".to_string()],
        scheme: "DemoApp",
        dd_dir: &dd_dir,
        cache_base: &cache_base,
        package_resolved_exists: true,
        locked_packages: false,
        developer_dir: None,
        timeout: std::time::Duration::from_millis(50),
    })
    .expect_err("hanging xcodebuild -resolvePackageDependencies must time out");
    assert!(
        err_to.to_string().contains("timed out"),
        "expected timeout error, got: {err_to}"
    );
}

#[tokio::test]
pub(super) async fn flutter_stale_root_fails_fast_with_null_engine_while_compilable_flutter_passes()
{
    let td = tempfile::tempdir().unwrap();
    let stale_root = td.path().join("flutter-stale");
    fs::create_dir_all(stale_root.join("ios/Flutter")).unwrap();
    fs::create_dir_all(stale_root.join("ios/Pods")).unwrap();
    fs::write(stale_root.join("pubspec.yaml"), "name: demo\n").unwrap();
    fs::write(
        stale_root.join("ios/Flutter/Generated.xcconfig"),
        "// Generated file\nFLUTTER_ROOT=/nonexistent/flutter-sdk-xyz\n",
    )
    .unwrap();

    // Isolated HOME so `flutter` is absent from all searched paths.
    let mut empty_home_env = std::collections::HashMap::new();
    empty_home_env.insert(
        "HOME".to_string(),
        td.path().join("empty-home").display().to_string(),
    );
    let err = check_local_framework_prerequisites_with_env_and_container(
        &stale_root,
        Some(&empty_home_env),
        None,
    )
    .expect_err("stale non-existent FLUTTER_ROOT must fail fast when flutter is absent")
    .to_string();
    assert!(
        err.contains("missing_flutter_sdk")
            && err.contains("/nonexistent/flutter-sdk-xyz")
            && err.contains("FLUTTER_ROOT"),
        "unexpected error: {err}"
    );

    // Providing an existing FLUTTER_ROOT override in build_env satisfies the check.
    let valid_sdk = td.path().join("fake-flutter-sdk");
    fs::create_dir_all(&valid_sdk).unwrap();
    let mut override_env = empty_home_env.clone();
    override_env.insert("FLUTTER_ROOT".to_string(), valid_sdk.display().to_string());
    check_local_framework_prerequisites_with_env_and_container(
        &stale_root,
        Some(&override_env),
        None,
    )
    .expect("existing FLUTTER_ROOT override must pass prerequisite check");

    // Compilable Flutter shell without a broken FLUTTER_ROOT path must NOT fail fast even when
    // `flutter` is not installed (`shell-flutter-compilable` invariant).
    let compilable_root = td.path().join("flutter-compilable");
    fs::create_dir_all(compilable_root.join("ios/Flutter")).unwrap();
    fs::write(compilable_root.join("pubspec.yaml"), "name: demo\n").unwrap();
    fs::write(
        compilable_root.join("ios/Flutter/Generated.xcconfig"),
        "FLUTTER_BUILD_NAME=1.0.0\n",
    )
    .unwrap();
    check_local_framework_prerequisites_with_env_and_container(
        &compilable_root,
        Some(&empty_home_env),
        None,
    )
    .expect("Flutter repo without broken FLUTTER_ROOT must remain compilable");

    // End-to-end `run_local_pipeline` on stale FLUTTER_ROOT (when host has no flutter):
    // if host does not have flutter installed, returns clean fail-fast JSON with engine=null.
    if check_local_framework_prerequisites(&stale_root).is_err() {
        let out = run_local_pipeline(LocalBuildOptions {
            repo_dir: stale_root.clone(),
            mode: "build".into(),
            scheme: "Runner".into(),
            platform: "ios-simulator".into(),
            engine: LocalBuildEngine::Auto,
            cache_dir_override: Some(td.path().join("cache")),
            xcodebuild_bin_override: Some(PathBuf::from("/nonexistent/xcodebuild-must-not-run")),
            quiet: true,
            ..Default::default()
        })
        .await
        .expect("stale FLUTTER_ROOT must return clean fail-fast JSON");
        assert_eq!(out["ok"], false);
        assert_eq!(out["status"], "failed");
        assert!(out["engine"].is_null(), "expected engine=null, got: {out}");
        assert!(
            out["error"]
                .as_str()
                .unwrap_or("")
                .contains("missing_flutter_sdk"),
            "expected missing_flutter_sdk in error, got: {out}"
        );
    }
}

#[test]
pub(super) fn direct_script_failure_populates_error_diagnostics_and_prereq_warnings_merge_into_json(
) {
    let flutter_crash = "PBXShellScriptBuildPhase 'Run Script' (Runner) failed (exit Some(127)):\n/bin/sh: /nonexistent/flutter-sdk/packages/flutter_tools/bin/xcode_backend.sh: No such file or directory";
    let diags = crate::local_pipeline::extract_direct_engine_diagnostics(flutter_crash, None, 50);
    assert!(
        !diags.is_empty(),
        "direct shell script failure must never return diagnostics=[]"
    );
    assert_eq!(diags[0].severity, "error");
    assert!(
        diags[0].message.contains("PBXShellScriptBuildPhase")
            && diags[0].message.contains("No such file or directory"),
        "unexpected diagnostic message: {:?}",
        diags[0]
    );

    let rn_crash = "PBXShellScriptBuildPhase 'Bundle React Native code and images' (RNApp) failed (exit Some(1)): error: NODE_BINARY is not set";
    let rn_diags = crate::local_pipeline::extract_direct_engine_diagnostics(rn_crash, None, 50);
    assert!(!rn_diags.is_empty());
    assert_eq!(rn_diags[0].severity, "error");
    assert!(rn_diags[0].message.contains("NODE_BINARY is not set"));

    // Verify `attach_prereq_warnings` merges into existing JSON `warnings` array without duplicates.
    let mut report = serde_json::json!({
        "status": "succeeded",
        "warnings": ["existing warning"],
    });
    crate::local_pipeline::attach_prereq_warnings(
        &mut report,
        &[
            "existing warning".to_string(),
            "prerequisite warning [stale_node_modules]: run npm install".to_string(),
        ],
    );
    let arr = report["warnings"].as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0], "existing warning");
    assert!(arr[1].as_str().unwrap().contains("stale_node_modules"));

    // And creates `warnings` array when absent.
    let mut bare = serde_json::json!({"status": "succeeded"});
    crate::local_pipeline::attach_prereq_warnings(
        &mut bare,
        &["prerequisite warning [stale_node_modules]: run npm install".to_string()],
    );
    assert_eq!(bare["warnings"].as_array().unwrap().len(), 1);
}

#[test]
pub(super) fn resolve_direct_script_env_injects_xcloom_json_build_env_and_blocks_untrusted_pr() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("rn-repo");
    fs::create_dir_all(repo.join("ios")).unwrap();
    fs::write(
        repo.join("package.json"),
        r#"{"name":"rn","dependencies":{"react-native":"0.76.0"}}"#,
    )
    .unwrap();
    let fake_node = td.path().join("custom-node");
    #[cfg(unix)]
    xcloom_test_support::write_cached_stub_script(&fake_node, "#!/bin/sh\necho v22.0.0\n");
    #[cfg(not(unix))]
    fs::write(&fake_node, "#!/bin/sh\necho v22.0.0\n").unwrap();

    let mut cfg = xcloom_core::config::XCLoomRepoConfig::default();
    cfg.build_env
        .insert("NODE_BINARY".into(), fake_node.display().to_string());
    cfg.build_env
        .insert("CUSTOM_SCRIPT_VAR".into(), "from-xcloom-json".into());

    let (trusted_env, _warns) =
        crate::local_pipeline::direct::resolve_direct_script_env(&repo, Some(&cfg), false);
    assert_eq!(
        trusted_env.get("NODE_BINARY").map(String::as_str),
        Some(fake_node.to_string_lossy().as_ref()),
        "direct script_env must receive NODE_BINARY from .xcloom.json build_env"
    );
    assert_eq!(
        trusted_env.get("CUSTOM_SCRIPT_VAR").map(String::as_str),
        Some("from-xcloom-json"),
        "direct script_env must receive custom .xcloom.json build_env keys"
    );
    assert!(
        trusted_env.contains_key("PATH"),
        "direct script_env must receive resolved PATH for framework projects"
    );

    let (untrusted_env, untrusted_warns) =
        crate::local_pipeline::direct::resolve_direct_script_env(&repo, Some(&cfg), true);
    assert!(
        untrusted_env.is_empty() && untrusted_warns.is_empty(),
        "untrusted PR builds must not inject framework/config script_env"
    );
}

#[tokio::test]
pub(super) async fn local_pipeline_warm_slot_e2e_rewrites_diagnostics_sets_git_env_and_respects_opt_out(
) {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let cache = td.path().join("cache");
    fs::create_dir_all(repo.join("DemoApp.xcodeproj/xcshareddata/xcschemes")).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(
        repo.join("DemoApp.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{ objects = {}; }\n",
    )
    .unwrap();
    fs::write(
        repo.join("DemoApp.xcodeproj/xcshareddata/xcschemes/DemoApp.xcscheme"),
        "<?xml version=\"1.0\"?><Scheme version=\"1.7\"></Scheme>\n",
    )
    .unwrap();
    fs::write(repo.join("Sources/Main.swift"), "let x = 1\n").unwrap();

    // Initialize a real git repo so repo_key, git_head, and GIT_DIR/GIT_WORK_TREE injection work.
    assert!(Command::new("git")
        .args(["-c", "core.fsync=none", "init", "-q"])
        .current_dir(&repo)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args(["-c", "core.fsync=none", "add", "."])
        .current_dir(&repo)
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args([
            "-c",
            "core.fsync=none",
            "-c",
            "user.email=dev@example.com",
            "-c",
            "user.name=Dev",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "init",
        ])
        .current_dir(&repo)
        .status()
        .unwrap()
        .success());

    let capture_file = td.path().join("stub-capture.txt");
    let stub = td.path().join("stub-xcodebuild.sh");
    let stub_body = format!(
        r#"#!/bin/sh
set -eu
DD=""
RES=""
PREV=""
for arg in "$@"; do
  if [ "$PREV" = "-derivedDataPath" ]; then DD="$arg"; fi
  if [ "$PREV" = "-resultBundlePath" ]; then RES="$arg"; fi
  PREV="$arg"
done
GIT_HEAD=$(git rev-parse HEAD 2>/dev/null || true)
printf 'PWD=%s\nGIT_DIR=%s\nGIT_WORK_TREE=%s\nGIT_HEAD=%s\nRES=%s\n' "$PWD" "${{GIT_DIR:-}}" "${{GIT_WORK_TREE:-}}" "$GIT_HEAD" "$RES" > "{}"
if [ -n "$DD" ]; then
  PROD="$DD/Build/Products/Debug-iphonesimulator"
  mkdir -p "$PROD/AlphaStale.app" "$PROD/DemoApp.app"
  echo "stale" > "$PROD/AlphaStale.app/Info.plist"
  touch -t 202001010000 "$PROD/AlphaStale.app/Info.plist" "$PROD/AlphaStale.app"
  echo "fresh" > "$PROD/DemoApp.app/Info.plist"
  echo "bin" > "$PROD/DemoApp.app/DemoApp"
fi
echo "$PWD/Sources/Main.swift:1:5: warning: immutable value 'x' was never used"
echo "** BUILD SUCCEEDED **"
"#,
        capture_file.display()
    );
    #[cfg(unix)]
    xcloom_test_support::write_cached_stub_script(&stub, &stub_body);
    #[cfg(not(unix))]
    fs::write(&stub, &stub_body).unwrap();

    let repo_canon = fs::canonicalize(&repo).unwrap();

    // Run 1: warm slots enabled, relative `-resultBundlePath` passed via `extra_xcode_args`.
    let out = run_local_pipeline(LocalBuildOptions {
        repo_dir: repo.clone(),
        mode: "build".into(),
        scheme: "DemoApp".into(),
        platform: "ios-simulator".into(),
        engine: LocalBuildEngine::Xcodebuild,
        cache_dir_override: Some(cache.clone()),
        xcodebuild_bin_override: Some(stub.clone()),
        extra_xcode_args: vec!["-resultBundlePath".into(), "out/test.xcresult".into()],
        no_warm_slots: false,
        quiet: true,
        ..Default::default()
    })
    .await
    .expect("warm slot E2E pipeline run must succeed");

    assert_eq!(out["status"], "succeeded", "out: {out}");

    #[cfg(target_os = "macos")]
    {
        let captured = fs::read_to_string(&capture_file).unwrap();
        assert_eq!(
            out["warm_slot"]["slot_index"], 0,
            "macOS xcodebuild run must use warm slot 0: {out}"
        );
        assert!(out["warm_slot"]["skipped_reason"].is_null(), "out: {out}");

        // Diagnostics and saved `xcodebuild.log` must never leak warm-slot `src/` paths.
        let diag_str = out["diagnostics"].to_string();
        assert!(
            !diag_str.contains("warm-slots"),
            "diagnostics leaked warm-slot path: {diag_str}"
        );
        let log_path = out["xcodebuild_log"].as_str().expect("xcodebuild_log path");
        let saved_log = fs::read_to_string(log_path).unwrap();
        assert!(
            saved_log.contains(&repo_canon.to_string_lossy().to_string())
                && !saved_log.contains("warm-slots"),
            "saved xcodebuild.log must rewrite slot paths back to caller repo: {saved_log}"
        );

        // Materialized `.app` must live in caller's DD (not warm-slots) and pick fresh DemoApp.app.
        let app_path = out["app_path"].as_str().expect("materialized app_path");
        assert!(
            app_path.ends_with("/DemoApp.app") && !app_path.contains("warm-slots"),
            "unexpected materialized app_path: {app_path}"
        );
        assert!(Path::new(app_path).is_dir());
        assert!(
            !Path::new(app_path)
                .parent()
                .unwrap()
                .join("AlphaStale.app")
                .exists(),
            "stale unrelated .app must not be materialized into caller products dir"
        );

        // Worktree-specific GIT_DIR / GIT_WORK_TREE must NOT be injected into xcodebuild's env
        // (they would bust Xcode's BuildDescription environment hash across worktrees), while
        // `git rev-parse HEAD` inside `slot/src` still resolves the caller's exact HEAD via
        // the constant-path slot-local `.git` pointer!
        assert!(
            captured.contains("GIT_DIR=\n"),
            "stub must NOT receive worktree-specific GIT_DIR: {captured}"
        );
        assert!(
            captured.contains("GIT_WORK_TREE=\n"),
            "stub must NOT receive worktree-specific GIT_WORK_TREE: {captured}"
        );
        let expected_head = crate::local_pipeline::warm_slots::read_git_head(&repo);
        assert!(
            !expected_head.is_empty() && captured.contains(&format!("GIT_HEAD={expected_head}\n")),
            "slot-local gitdir must resolve exact caller HEAD ({expected_head}): {captured}"
        );
        let res_line = captured
            .lines()
            .find_map(|l| l.strip_prefix("RES="))
            .unwrap_or("");
        assert!(
            res_line.starts_with('/') && res_line.ends_with("/out/test.xcresult"),
            "relative -resultBundlePath must be absolutized before running in warm slot: {res_line}"
        );

        // lldb_source_map `/^wt` must map to caller's worktree, not slot/src.
        let lldb_arr = out["cache_setup"]["lldb_source_map"]
            .as_array()
            .expect("lldb_source_map array");
        if let Some(wt_map) = lldb_arr.iter().find(|pair| pair[0] == "/^wt") {
            assert_eq!(
                wt_map[1].as_str().unwrap_or(""),
                repo_canon.to_string_lossy(),
                "lldb_source_map `/^wt` must reference caller worktree, not warm slot: {lldb_arr:?}"
            );
        }
    }

    // Run 2: `--no-warm-slots` opts out and executes in-place at `repo_canon`.
    let out_opt_out = run_local_pipeline(LocalBuildOptions {
        repo_dir: repo.clone(),
        mode: "build".into(),
        scheme: "DemoApp".into(),
        platform: "ios-simulator".into(),
        engine: LocalBuildEngine::Xcodebuild,
        cache_dir_override: Some(cache),
        xcodebuild_bin_override: Some(stub),
        no_warm_slots: true,
        quiet: true,
        ..Default::default()
    })
    .await
    .expect("opt-out E2E pipeline run must succeed");

    assert_eq!(out_opt_out["status"], "succeeded", "out: {out_opt_out}");
    assert!(out_opt_out["warm_slot"]["slot_index"].is_null());
    let skipped = out_opt_out["warm_slot"]["skipped_reason"]
        .as_str()
        .unwrap_or("");
    if cfg!(target_os = "macos") {
        assert!(
            skipped.contains("--no-warm-slots"),
            "expected opt-out reason: {}",
            out_opt_out["warm_slot"]
        );
    } else {
        assert!(
            skipped.contains("unsupported platform") || skipped.contains("--no-warm-slots"),
            "expected non-macOS or opt-out reason: {}",
            out_opt_out["warm_slot"]
        );
    }
    let captured_opt_out = fs::read_to_string(&capture_file).unwrap();
    assert!(
        captured_opt_out.contains(&format!("PWD={}", repo_canon.display())),
        "with no_warm_slots=true, xcodebuild must run in caller repo: {captured_opt_out}"
    );
}

#[test]
pub(super) fn local_ios_device_keychain_signing_fallback_omits_code_signing_allowed_no() {
    // 1. Physical iOS build with Keychain signing allowed (e.g. `direct` -> `xcodebuild` fallback)
    //    MUST NOT pass `CODE_SIGNING_ALLOWED=NO` / `CODE_SIGNING_REQUIRED=NO`, otherwise the output
    //    `.app` is unsigned and `devicectl install` immediately rejects it.
    let signed_ios_cmd = build_local_xcodebuild_cmd(&LocalXcodebuildCmdInput {
        container_args: &["-project".into(), "Demo.xcodeproj".into()],
        scheme: "Demo",
        cfg_name: "Debug",
        platform: ApplePlatform::Ios,
        dd_dir: Path::new("/tmp/dd"),
        archive_path: None,
        mode: "build",
        use_xcode_archive: false,
        export_symbols: false,
        team_id: "TEAMDEV123",
        build_num: "1",
        vcfg: None,
        comp_mode_override: None,
        local_resolved_min: None,
        cache_flags: &[],
        extra_xcode_args: &[],
        auth_flags: &[],
        allow_untrusted_plugins: true,
        locked_packages: false,
        allow_device_keychain_signing: true,
    });
    assert!(
        !signed_ios_cmd.contains(&"CODE_SIGNING_ALLOWED=NO".to_string()),
        "physical ios Keychain-signing build must omit CODE_SIGNING_ALLOWED=NO: {signed_ios_cmd:?}"
    );
    assert!(
        !signed_ios_cmd.contains(&"CODE_SIGNING_REQUIRED=NO".to_string()),
        "physical ios Keychain-signing build must omit CODE_SIGNING_REQUIRED=NO: {signed_ios_cmd:?}"
    );
    assert!(
        signed_ios_cmd.contains(&"DEVELOPMENT_TEAM=TEAMDEV123".to_string()),
        "physical ios Keychain-signing build must forward DEVELOPMENT_TEAM: {signed_ios_cmd:?}"
    );
    assert!(
        signed_ios_cmd.contains(&"CODE_SIGN_STYLE=Automatic".to_string()),
        "physical ios Keychain-signing build with team_id must set CODE_SIGN_STYLE=Automatic: {signed_ios_cmd:?}"
    );

    // 2. Explicitly unsigned / CI / untrusted physical iOS build keeps `CODE_SIGNING_ALLOWED=NO`.
    let unsigned_ios_cmd = build_local_xcodebuild_cmd(&LocalXcodebuildCmdInput {
        container_args: &["-project".into(), "Demo.xcodeproj".into()],
        scheme: "Demo",
        cfg_name: "Debug",
        platform: ApplePlatform::Ios,
        dd_dir: Path::new("/tmp/dd"),
        archive_path: None,
        mode: "build",
        use_xcode_archive: false,
        export_symbols: false,
        team_id: "TEAMDEV123",
        build_num: "1",
        vcfg: None,
        comp_mode_override: None,
        local_resolved_min: None,
        cache_flags: &[],
        extra_xcode_args: &[],
        auth_flags: &[],
        allow_untrusted_plugins: true,
        locked_packages: false,
        allow_device_keychain_signing: false,
    });
    assert!(
        unsigned_ios_cmd.contains(&"CODE_SIGNING_ALLOWED=NO".to_string()),
        "unsigned ios build path must retain CODE_SIGNING_ALLOWED=NO: {unsigned_ios_cmd:?}"
    );

    // 3. Simulator builds never inject `DEVELOPMENT_TEAM` / `CODE_SIGN_STYLE=Automatic` even when
    //    `allow_device_keychain_signing` is true.
    let sim_cmd = build_local_xcodebuild_cmd(&LocalXcodebuildCmdInput {
        container_args: &["-project".into(), "Demo.xcodeproj".into()],
        scheme: "Demo",
        cfg_name: "Debug",
        platform: ApplePlatform::IosSimulator,
        dd_dir: Path::new("/tmp/dd"),
        archive_path: None,
        mode: "build",
        use_xcode_archive: false,
        export_symbols: false,
        team_id: "TEAMDEV123",
        build_num: "1",
        vcfg: None,
        comp_mode_override: None,
        local_resolved_min: None,
        cache_flags: &[],
        extra_xcode_args: &[],
        auth_flags: &[],
        allow_untrusted_plugins: true,
        locked_packages: false,
        allow_device_keychain_signing: true,
    });
    assert!(
        !sim_cmd.contains(&"DEVELOPMENT_TEAM=TEAMDEV123".to_string()),
        "simulator build must not inject DEVELOPMENT_TEAM: {sim_cmd:?}"
    );
    assert!(
        !sim_cmd.contains(&"CODE_SIGN_STYLE=Automatic".to_string()),
        "simulator build must not inject CODE_SIGN_STYLE=Automatic: {sim_cmd:?}"
    );
}

#[test]
pub(super) fn no_upload_symbols_cli_override_gates_xcodebuild_debug_format() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    // `.xcloom.json` explicitly enables upload_symbols = true.
    fs::write(
        repo.join(".xcloom.json"),
        r#"{"scheme":"Demo","export":{"upload_symbols":true}}"#,
    )
    .unwrap();
    let cfg = XCLoomRepoConfig::load_optional(&repo).unwrap().unwrap();
    assert!(cfg.export.upload_symbols);

    // Explicit CLI `--no-upload-symbols` (`Some(false)`) MUST override `.xcloom.json` on archive & testflight.
    let archive_sym = crate::local_pipeline::direct::resolve_local_upload_symbols(
        Some(false),
        &repo,
        Some(&cfg),
        false,
        None,
        "archive",
    );
    let tf_sym = crate::local_pipeline::direct::resolve_local_upload_symbols(
        Some(false),
        &repo,
        Some(&cfg),
        false,
        None,
        "testflight",
    );
    assert!(
        !archive_sym,
        "--no-upload-symbols must disable archive symbols"
    );
    assert!(
        !tf_sym,
        "--no-upload-symbols must disable testflight symbols"
    );

    let cmd_no_sym = build_local_xcodebuild_cmd(&LocalXcodebuildCmdInput {
        container_args: &["-project".into(), "Demo.xcodeproj".into()],
        scheme: "Demo",
        cfg_name: "Release",
        platform: ApplePlatform::Ios,
        dd_dir: Path::new("/tmp/dd"),
        archive_path: None,
        mode: "archive",
        use_xcode_archive: false,
        export_symbols: archive_sym,
        team_id: "TEAM123456",
        build_num: "42",
        vcfg: Some(&cfg),
        comp_mode_override: None,
        local_resolved_min: None,
        cache_flags: &[],
        extra_xcode_args: &[],
        auth_flags: &[],
        allow_untrusted_plugins: true,
        locked_packages: false,
        allow_device_keychain_signing: false,
    });
    assert!(
        cmd_no_sym.contains(&"DEBUG_INFORMATION_FORMAT=dwarf".to_string()),
        "archive with --no-upload-symbols must use dwarf: {cmd_no_sym:?}"
    );
    assert!(
        !cmd_no_sym.contains(&"DEBUG_INFORMATION_FORMAT=dwarf-with-dsym".to_string()),
        "archive with --no-upload-symbols must not emit dwarf-with-dsym: {cmd_no_sym:?}"
    );

    let cmd_with_sym = build_local_xcodebuild_cmd(&LocalXcodebuildCmdInput {
        container_args: &["-project".into(), "Demo.xcodeproj".into()],
        scheme: "Demo",
        cfg_name: "Release",
        platform: ApplePlatform::Ios,
        dd_dir: Path::new("/tmp/dd"),
        archive_path: None,
        mode: "archive",
        use_xcode_archive: false,
        export_symbols: true,
        team_id: "TEAM123456",
        build_num: "42",
        vcfg: Some(&cfg),
        comp_mode_override: None,
        local_resolved_min: None,
        cache_flags: &[],
        extra_xcode_args: &[],
        auth_flags: &[],
        allow_untrusted_plugins: true,
        locked_packages: false,
        allow_device_keychain_signing: false,
    });
    assert!(
        cmd_with_sym.contains(&"DEBUG_INFORMATION_FORMAT=dwarf-with-dsym".to_string()),
        "archive with upload_symbols=true must emit dwarf-with-dsym: {cmd_with_sym:?}"
    );
}

#[test]
pub(super) fn local_xcodebuild_l2_s3_cas_options() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join(".xcloom.json"),
        r#"{"scheme":"Demo","remote_cas":"s3://team-cas/ios/prod","remote_cas_read_only":false}"#,
    )
    .unwrap();

    let s3_env = |k: &str| match k {
        "AWS_ACCESS_KEY_ID" => Some("ak_test".into()),
        "AWS_SECRET_ACCESS_KEY" => Some("sk_test".into()),
        "AWS_REGION" => Some("us-east-1".into()),
        _ => None,
    };
    let active =
        resolve_local_xcodebuild_l2_s3_cas_with_env(false, None, false, false, &repo, None, s3_env);
    assert!(active.is_active(), "expected S3Active, got {active:?}");
    assert_eq!(active.active_url(), Some("s3://team-cas/ios/prod"));
    assert!(active.note().is_none());

    let trusted_opts = build_local_xcodebuild_cas_options(false, "27A9275", "27.0", &active);
    assert!(trusted_opts.kv_namespace.starts_with("trusted/"));
    assert_eq!(trusted_opts.s3_key_prefix, "ios/prod");
    assert!(!trusted_opts.s3_read_only);
    let trusted_store = xcloom_cas::HybridCasStore::new_with_options(
        td.path().join("l1-trusted"),
        td.path().join("tmp-trusted"),
        None,
        trusted_opts,
    )
    .unwrap();
    assert!(trusted_store.kv_namespace().starts_with("trusted/"));

    // Untrusted PR MUST ignore repo `.xcloom.json` and force read_only + untrusted namespace.
    let untrusted_res = resolve_local_xcodebuild_l2_s3_cas_with_env(
        false,
        Some("s3://team-cas/ios/prod"),
        false,
        true,
        &repo,
        None,
        s3_env,
    );
    assert!(untrusted_res.is_active());
    let untrusted_opts =
        build_local_xcodebuild_cas_options(true, "27A9275", "27.0", &untrusted_res);
    assert!(untrusted_opts.kv_namespace.starts_with("untrusted/"));
    assert!(untrusted_opts.s3_read_only);
    let untrusted_store = xcloom_cas::HybridCasStore::new_with_options(
        td.path().join("l1-untrusted"),
        td.path().join("tmp-untrusted"),
        None,
        untrusted_opts,
    )
    .unwrap();
    assert!(untrusted_store.kv_namespace().starts_with("untrusted/"));

    // HTTP URLs report UnsupportedForXcodebuild honestly instead of faking L2 S3.
    let http_res = resolve_local_xcodebuild_l2_s3_cas_with_env(
        false,
        Some("https://cas.example.test"),
        false,
        false,
        &repo,
        None,
        s3_env,
    );
    assert!(!http_res.is_active());
    assert!(
        matches!(
            http_res,
            LocalXcodebuildL2CasResolution::UnsupportedForXcodebuild { .. }
        ),
        "expected UnsupportedForXcodebuild, got {http_res:?}"
    );
    assert!(http_res.note().is_some_and(|n| n.contains("s3://")));

    // The note is printed and put in `--json`: a password in the URL never appears in it, even
    // one with characters (`,` `]` `>`) that end a URL in free text.
    for secret in ["s3cr,et1", "pw]et2", "pw>et3"] {
        let url = format!("https://user:{secret}@example.invalid/cas");
        let res = resolve_local_xcodebuild_l2_s3_cas_with_env(
            false,
            Some(&url),
            false,
            false,
            &repo,
            None,
            s3_env,
        );
        let note = res.note().unwrap();
        assert!(!note.contains(secret), "{note}");
        assert!(
            note.contains("'https://<redacted>@example.invalid/cas'"),
            "{note}"
        );
    }
    let unavailable_url = "s3://key:pw]et4@team-cas/ios";
    let res = resolve_local_xcodebuild_l2_s3_cas_with_env(
        false,
        Some(unavailable_url),
        false,
        false,
        &repo,
        None,
        |_| None,
    );
    if let Some(note) = res.note() {
        assert!(!note.contains("et4"), "{note}");
    }

    // Missing S3 creds report Unavailable honestly.
    let unavail = resolve_local_xcodebuild_l2_s3_cas_with_env(
        false,
        Some("s3://team-cas/ios"),
        false,
        false,
        &repo,
        None,
        |_| None,
    );
    assert!(!unavail.is_active());
    assert!(matches!(
        unavail,
        LocalXcodebuildL2CasResolution::Unavailable { .. }
    ));
}

#[test]
pub(super) fn direct_spm_resolve_locked_packages_enforces_lockfile_and_flags() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let dd_dir = td.path().join("dd");
    let cache_base = td.path().join("cache");
    fs::create_dir_all(&repo).unwrap();

    // 1. Xcode project Direct SPM auto-resolve with `locked_packages: true` & missing Package.resolved MUST fail.
    let argv_log = td.path().join("argv.log");
    let stub_xc = td.path().join("stub-xcodebuild.sh");
    xcloom_test_support::write_cached_stub_script(
        &stub_xc,
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\nexit 0\n",
            argv_log.display()
        ),
    );
    let err_missing = resolve_remote_spm_for_direct(&DirectRemoteSpmResolveInput {
        xcodebuild_bin: &stub_xc,
        repo_real: &repo,
        container_args: &["-project".to_string(), "Demo.xcodeproj".to_string()],
        scheme: "Demo",
        dd_dir: &dd_dir,
        cache_base: &cache_base,
        package_resolved_exists: false,
        locked_packages: true,
        developer_dir: None,
        timeout: std::time::Duration::from_secs(5),
    })
    .expect_err("locked_packages=true without Package.resolved must fail");
    assert!(
        format!("{err_missing:#}").contains("Package.resolved"),
        "unexpected error: {err_missing:#}"
    );

    // 2. With `package_resolved_exists: true` and `locked_packages: true`, passes strict locking flags.
    resolve_remote_spm_for_direct(&DirectRemoteSpmResolveInput {
        xcodebuild_bin: &stub_xc,
        repo_real: &repo,
        container_args: &["-project".to_string(), "Demo.xcodeproj".to_string()],
        scheme: "Demo",
        dd_dir: &dd_dir,
        cache_base: &cache_base,
        package_resolved_exists: true,
        locked_packages: true,
        developer_dir: None,
        timeout: std::time::Duration::from_secs(5),
    })
    .unwrap();
    let logged = fs::read_to_string(&argv_log).unwrap();
    assert!(
        logged.contains("-onlyUsePackageVersionsFromResolvedFile"),
        "locked direct SPM resolve must pass -onlyUsePackageVersionsFromResolvedFile: {logged}"
    );
    assert!(
        logged.contains("-skipPackageUpdates"),
        "locked direct SPM resolve must pass -skipPackageUpdates: {logged}"
    );

    // 3. Standalone Package.swift with `locked_packages: true` and no Package.resolved MUST fail.
    let pkg = td.path().join("SoloPkg");
    fs::create_dir_all(&pkg).unwrap();
    fs::write(pkg.join("Package.swift"), "// swift-tools-version: 6.0\n").unwrap();
    let err_pkg = resolve_standalone_spm_to_shared_snapshot_with_locked(
        &pkg,
        &pkg,
        &cache_base,
        None,
        "27A9275",
        std::time::Duration::from_secs(5),
        true,
    )
    .expect_err("standalone SPM with locked_packages=true and no Package.resolved must fail");
    assert!(
        format!("{err_pkg:#}").contains("Package.resolved"),
        "unexpected error: {err_pkg:#}"
    );
}

#[test]
pub(super) fn repo_swift_compiler_settings_and_direct_asc_upload_parity() {
    let mut cfg = XCLoomRepoConfig {
        compilation_mode: "wholemodule".into(),
        optimization_level: "-Osize".into(),
        ..Default::default()
    };
    cfg.build_settings
        .insert("SWIFT_OPTIMIZATION_LEVEL".into(), "-O".into());

    // `XCLOOM_COMPILATION_MODE` env overrides `cfg.compilation_mode`.
    let settings = resolve_repo_swift_compiler_settings(Some(&cfg), Some("singlefile"));
    assert_eq!(
        settings.get("SWIFT_COMPILATION_MODE").map(String::as_str),
        Some("singlefile")
    );
    assert_eq!(
        settings.get("SWIFT_OPTIMIZATION_LEVEL").map(String::as_str),
        Some("-Osize")
    );

    // In `build_local_xcodebuild_cmd`, `cfg.build_settings` wins over top-level shorthand,
    // while `compilation_mode` and `XCLOOM_COMPILATION_MODE` are emitted cleanly.
    let cmd = build_local_xcodebuild_cmd(&LocalXcodebuildCmdInput {
        container_args: &["-project".into(), "Demo.xcodeproj".into()],
        scheme: "Demo",
        cfg_name: "Release",
        platform: ApplePlatform::IosSimulator,
        dd_dir: Path::new("/tmp/dd"),
        archive_path: None,
        mode: "build",
        use_xcode_archive: false,
        export_symbols: false,
        team_id: "",
        build_num: "1",
        vcfg: Some(&cfg),
        comp_mode_override: Some("singlefile"),
        local_resolved_min: None,
        cache_flags: &[],
        extra_xcode_args: &[],
        auth_flags: &[],
        allow_untrusted_plugins: true,
        locked_packages: false,
        allow_device_keychain_signing: false,
    });
    assert!(
        cmd.contains(&"SWIFT_COMPILATION_MODE=singlefile".to_string()),
        "{cmd:?}"
    );
    assert!(
        cmd.contains(&"SWIFT_OPTIMIZATION_LEVEL=-O".to_string()),
        "{cmd:?}"
    );

    // `export.direct_asc_upload: false` is refused locally too (not only on remote workers).
    assert!(require_direct_asc_upload(true).is_ok());
    let err = require_direct_asc_upload(false).unwrap_err();
    assert!(format!("{err:#}").contains("direct_asc_upload"), "{err:#}");
}

/// A verified `checkouts-v1` snapshot restored on a fresh "VM" (empty `dd`, no local store) makes
/// Direct preflight Eligible with zero `xcodebuild -resolvePackageDependencies`, and leaves
/// `dd/SourcePackages` (the directory `xcodebuild` owns) untouched. A snapshot for another
/// `Package.resolved` is refused, so the build resolves normally instead of using it.
#[tokio::test]
async fn checkouts_snapshot_hit_skips_xcodebuild_resolve_and_rejects_foreign_snapshots() {
    // The fixture must build on the Direct engine whichever Xcode the host has.
    xcloom_direct::product_spec::live::test_specs::assume_matched();
    use crate::local_pipeline::remote_spm_cache::checkouts::{
        extract_checkouts_snapshot_archive, pack_checkouts_snapshot_zstd, CheckoutsPack,
        CHECKOUTS_SNAPSHOT_DIR,
    };
    use crate::local_pipeline::remote_spm_cache::BareSpmArchiveLimits;

    let td = tempfile::tempdir().unwrap();
    let stub_xc = td.path().join("stub-resolve-xcodebuild.sh");
    xcloom_test_support::write_cached_stub_script(&stub_xc, STUB_RESOLVE_XCODEBUILD_SH);
    let poison_xc = td.path().join("must-not-spawn-xcodebuild");
    let preflight = |opts: &LocalBuildOptions, repo: &Path, cache: &Path, dd: &Path, xc: &Path| {
        let (opts, repo, cache, dd, xc) = (
            opts.clone(),
            repo.to_path_buf(),
            cache.to_path_buf(),
            dd.to_path_buf(),
            xc.to_path_buf(),
        );
        async move {
            select_local_engine_with_spm_preflight(&LocalEnginePreflightInput {
                opts: &opts,
                repo_real: &repo,
                cache_base: &cache,
                dd_dir: &dd,
                effective_vcfg: None,
                scheme_early: "DemoApp",
                platform_early: ApplePlatform::IosSimulator,
                cfg_early: "Debug",
                has_direct_device_signing: false,
                has_xcodebuild_override: false,
                spm_resolve_xcodebuild_bin: &xc,
                spm_seed_enabled: false,
                auto_resolve_spm_enabled: true,
                is_macos_host: true,
            })
            .await
        }
    };
    let opts_for = |repo: &Path| LocalBuildOptions {
        repo_dir: repo.to_path_buf(),
        mode: "build".into(),
        scheme: "DemoApp".into(),
        platform: "ios-simulator".into(),
        engine: LocalBuildEngine::Auto,
        hosted_ephemeral_vm: true,
        quiet: true,
        ..Default::default()
    };

    // VM 1: cold resolve through the stub, then pack the snapshot the save step would upload.
    let vm1 = td.path().join("vm1");
    create_remote_spm_demo_repo(&vm1.join("repo"), true);
    let dd1 = vm1.join("dd");
    let out1 = preflight(
        &opts_for(&vm1.join("repo")),
        &vm1.join("repo"),
        &vm1.join("cache"),
        &dd1,
        &stub_xc,
    )
    .await;
    assert_eq!(out1.engine, LocalBuildEngine::Direct);
    assert!(out1.spm_resolve_ms > 0 && dd1.join("resolve-argv.log").is_file());
    fs::create_dir_all(dd1.join("SourcePackages/checkouts/AcmeKit/.git")).unwrap();
    fs::write(
        dd1.join("SourcePackages/workspace-state.json"),
        r#"{"object":{"artifacts":[],"dependencies":[{"basedOn":null,"packageRef":{"identity":"acmekit","kind":"remoteSourceControl","location":"https://github.com/example/AcmeKit","name":"AcmeKit"},"state":{"checkoutState":{"revision":"1111111111111111111111111111111111111111","version":"1.0.0"},"name":"sourceControlCheckout"},"subpath":"AcmeKit"}]},"version":6}"#,
    )
    .unwrap();
    let resolved_rel =
        "DemoApp.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved";
    let archive = td.path().join("snapshot.tar.zst");
    let limits = BareSpmArchiveLimits::default();
    let packed = pack_checkouts_snapshot_zstd(
        &dd1.join("SourcePackages"),
        &vm1.join("repo").join(resolved_rel),
        &archive,
        &limits,
    )
    .unwrap();
    assert!(matches!(packed, CheckoutsPack::Packed(_)), "{packed:?}");

    // VM 2: fresh disk. Restore the snapshot, then preflight must not spawn `xcodebuild`.
    let vm2 = td.path().join("vm2");
    create_remote_spm_demo_repo(&vm2.join("repo"), true);
    let dd2 = vm2.join("dd");
    let snap_dir = dd2.join(CHECKOUTS_SNAPSHOT_DIR);
    extract_checkouts_snapshot_archive(
        &archive,
        &snap_dir,
        &vm2.join("repo").join(resolved_rel),
        None,
        "m",
        &limits,
    )
    .unwrap();
    let mut opts2 = opts_for(&vm2.join("repo"));
    opts2.cloned_source_packages_dir = Some(snap_dir.clone());
    let out2 = preflight(
        &opts2,
        &vm2.join("repo"),
        &vm2.join("cache"),
        &dd2,
        &poison_xc,
    )
    .await;
    assert_eq!(
        out2.engine,
        LocalBuildEngine::Direct,
        "{:?}",
        out2.fallback_reason
    );
    assert_eq!(out2.spm_resolve_ms, 0, "xcodebuild resolve must be skipped");
    assert!(!dd2.join("resolve-argv.log").exists());
    assert!(
        !dd2.join("SourcePackages").exists(),
        "xcodebuild's dir stays untouched"
    );
    assert!(!snap_dir.join("checkouts/AcmeKit/.git").exists());

    // VM 3: its Package.resolved pins another revision. The VM-1 snapshot is refused, nothing is
    // published, and preflight goes on to resolve (the poisoned binary fails, so it falls back).
    let vm3 = td.path().join("vm3");
    create_remote_spm_demo_repo(&vm3.join("repo"), true);
    let resolved3 = vm3.join("repo").join(resolved_rel);
    let bumped = fs::read_to_string(&resolved3)
        .unwrap()
        .replace("1111111111111111111111111111111111111111", &"2".repeat(40));
    fs::write(&resolved3, bumped).unwrap();
    let snap3 = vm3.join("dd").join(CHECKOUTS_SNAPSHOT_DIR);
    assert!(
        extract_checkouts_snapshot_archive(&archive, &snap3, &resolved3, None, "m", &limits)
            .is_err()
    );
    assert!(!snap3.exists());
    let out3 = preflight(
        &opts_for(&vm3.join("repo")),
        &vm3.join("repo"),
        &vm3.join("cache"),
        &vm3.join("dd"),
        &poison_xc,
    )
    .await;
    assert_eq!(out3.engine, LocalBuildEngine::Xcodebuild);
}
