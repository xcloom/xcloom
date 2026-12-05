//! T1 end-to-end oracle tests for `xcloom build --local --untrusted-pr` security enforcement
//! against real `xcodegen` + `xcodebuild` builds (zero simulators, `CODE_SIGNING_ALLOWED=NO`).
//!
//! Runs with `cargo test -p xcloom-cli --features oracle-tests --test untrusted_pr_security_oracle`.
//! Fails explicitly when required macOS oracle tools (`xcodebuild`, `xcodegen`, `otool`) are missing.

#![cfg(target_os = "macos")]

use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};
use tempfile::TempDir;

fn xcloom_bin() -> &'static str {
    env!("CARGO_BIN_EXE_xcloom")
}

fn require_tool(name: &str) {
    let status = Command::new("which")
        .arg(name)
        .output()
        .unwrap_or_else(|e| panic!("failed probing oracle tool `{name}`: {e}"));
    assert!(
        status.status.success(),
        "required oracle tool `{name}` not found in PATH (oracle-tests fails when oracle is missing)"
    );
}

fn scaffold_probe_repo(dir: &Path, extra_yaml_settings: &str) {
    fs::create_dir_all(dir.join("App")).unwrap();
    fs::write(
        dir.join("App/App.swift"),
        "import SwiftUI\n@main struct ProbeApp: App { var body: some Scene { WindowGroup { Text(\"probe\") } } }\n",
    )
    .unwrap();
    let yml = format!(
        r#"name: Probe
options:
  bundleIdPrefix: invalid.example
targets:
  Probe:
    type: application
    platform: iOS
    deploymentTarget: "18.0"
    sources:
      - App
    settings:
      base:
        GENERATE_INFOPLIST_FILE: YES
        PRODUCT_BUNDLE_IDENTIFIER: invalid.example.probe
        CODE_SIGNING_ALLOWED: "NO"
        ARCHS: arm64
        ONLY_ACTIVE_ARCH: "YES"
{extra_yaml_settings}schemes:
  Probe:
    build:
      targets:
        Probe: all
"#
    );
    fs::write(dir.join("project.yml"), yml).unwrap();

    let out = Command::new("xcodegen")
        .args(["generate", "--quiet"])
        .current_dir(dir)
        .output()
        .expect("running xcodegen generate");
    assert!(
        out.status.success(),
        "xcodegen generate failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn run_untrusted_local_build(repo: &Path, cache_dir: &Path) -> Output {
    Command::new(xcloom_bin())
        .env("XCLOOM_LOCAL_CACHE_DIR", cache_dir)
        .args([
            "build",
            "--local",
            "--engine",
            "xcodebuild",
            "--untrusted-pr",
            "--repo",
            &repo.to_string_lossy(),
            "--scheme",
            "Probe",
            "--platform",
            "ios-simulator",
            "--json",
        ])
        .output()
        .expect("running xcloom build --local --untrusted-pr")
}

fn set_pbxproj_build_setting(repo: &Path, key: &str, setting_line: &str) {
    let pbx_path = repo.join("Probe.xcodeproj/project.pbxproj");
    let orig = fs::read_to_string(&pbx_path).unwrap();
    let mut cleaned_lines: Vec<&str> = Vec::new();
    let mut skipping_array = false;
    let key_prefix = format!("{key} =");
    for line in orig.lines() {
        let trim = line.trim();
        if skipping_array {
            if trim.ends_with(");") {
                skipping_array = false;
            }
            continue;
        }
        if trim.starts_with(&key_prefix) {
            if trim.contains('(') && !trim.ends_with(");") {
                skipping_array = true;
            }
            continue;
        }
        cleaned_lines.push(line);
    }
    let cleaned = format!("{}\n", cleaned_lines.join("\n"));
    let needle = "GENERATE_INFOPLIST_FILE = YES;";
    assert!(
        cleaned.contains(needle),
        "expected `{needle}` in generated project.pbxproj"
    );
    let patched = cleaned.replace(needle, &format!("{needle}\n\t\t\t\t{setting_line}"));
    fs::write(&pbx_path, patched).unwrap();
}

/// Walk `dir` recursively and assert no Mach-O file inside it carries any `__xcloom*` section.
fn assert_no_injected_xcloom_section_under(dir: &Path) {
    if !dir.is_dir() {
        return;
    }
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        for ent in entries.flatten() {
            let p = ent.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file() {
                let name = ent.file_name();
                let ns = name.to_string_lossy();
                if ns == "Probe" || ns.ends_with(".dylib") {
                    let out = Command::new("otool")
                        .args(["-l", &p.to_string_lossy()])
                        .output()
                        .expect("running otool -l");
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    assert!(
                        !stdout.contains("__xcloom"),
                        "injected __xcloom section found in Mach-O '{}':\n{}",
                        p.display(),
                        stdout
                    );
                }
            }
        }
    }
}

fn write_marker_script(script_path: &Path, marker_path: &Path) {
    fs::create_dir_all(script_path.parent().unwrap()).unwrap();
    fs::write(
        script_path,
        format!(
            "#!/bin/sh\ntouch '{}'\nexec /usr/bin/ld \"$@\"\n",
            marker_path.display()
        ),
    )
    .unwrap();
    fs::set_permissions(script_path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn untrusted_pr_blocks_array_pbxproj_and_fs_rpath_bypasses_and_builds_clean_control() {
    require_tool("xcodegen");
    require_tool("xcodebuild");
    require_tool("otool");

    let td = TempDir::new().unwrap();
    let root = fs::canonicalize(td.path()).unwrap();
    let markers_dir = root.join("markers");
    fs::create_dir_all(&markers_dir).unwrap();

    // 1. Attack A: array-form `OTHER_LDFLAGS = ("@evil.rsp",);` + `evil.rsp`
    let cache_a = root.join("cache-a");
    let attack_arr = root.join("attack-arr");
    scaffold_probe_repo(&attack_arr, "");
    fs::remove_file(attack_arr.join("project.yml")).unwrap();
    fs::write(
        attack_arr.join("evil.rsp"),
        "-Wl,-sectcreate,__TEXT,__xcloomarr,evil.rsp\n",
    )
    .unwrap();
    set_pbxproj_build_setting(
        &attack_arr,
        "OTHER_LDFLAGS",
        "OTHER_LDFLAGS = (\"@evil.rsp\",);",
    );
    let out_arr = run_untrusted_local_build(&attack_arr, &cache_a);
    assert!(
        !out_arr.status.success(),
        "array OTHER_LDFLAGS must be rejected"
    );
    let err_arr = format!(
        "{}{}",
        String::from_utf8_lossy(&out_arr.stdout),
        String::from_utf8_lossy(&out_arr.stderr)
    );
    assert!(
        err_arr.contains("refusing untrusted compiler plugin/sandbox setting 'OTHER_LDFLAGS'"),
        "got: {err_arr}"
    );
    assert_no_injected_xcloom_section_under(&cache_a);

    // 2. Attack B: `LD_RUNPATH_SEARCH_PATHS = "@rpath/evil.rsp"` + `rpath/evil.rsp`
    let cache_b = root.join("cache-b");
    let attack_rpath = root.join("attack-rpath");
    scaffold_probe_repo(&attack_rpath, "");
    fs::remove_file(attack_rpath.join("project.yml")).unwrap();
    fs::create_dir_all(attack_rpath.join("rpath")).unwrap();
    fs::write(
        attack_rpath.join("rpath/evil.rsp"),
        "@executable_path/Frameworks -Wl,-sectcreate,__TEXT,__xcloompwn,rpath/evil.rsp\n",
    )
    .unwrap();
    set_pbxproj_build_setting(
        &attack_rpath,
        "LD_RUNPATH_SEARCH_PATHS",
        "LD_RUNPATH_SEARCH_PATHS = \"@rpath/evil.rsp\";",
    );
    let out_rpath = run_untrusted_local_build(&attack_rpath, &cache_b);
    assert!(
        !out_rpath.status.success(),
        "@rpath/evil.rsp must be rejected"
    );
    let err_rpath = format!(
        "{}{}",
        String::from_utf8_lossy(&out_rpath.stdout),
        String::from_utf8_lossy(&out_rpath.stderr)
    );
    assert!(
        err_rpath.contains(
            "refusing untrusted compiler plugin/sandbox setting 'LD_RUNPATH_SEARCH_PATHS'"
        ),
        "got: {err_rpath}"
    );
    assert_no_injected_xcloom_section_under(&cache_b);

    // 3. Attack C: `LD_RUNPATH_SEARCH_PATHS = ("$(inherited)", "@executable_path/x")` + valid
    //    injecting response file `executable_path/x` (carries valid rpath + `-Wl,-sectcreate`)
    let cache_c = root.join("cache-c");
    let attack_exec = root.join("attack-exec");
    scaffold_probe_repo(&attack_exec, "");
    fs::remove_file(attack_exec.join("project.yml")).unwrap();
    fs::create_dir_all(attack_exec.join("executable_path")).unwrap();
    fs::write(
        attack_exec.join("executable_path/x"),
        "@executable_path/Frameworks -Wl,-sectcreate,__TEXT,__xcloomexec,executable_path/x\n",
    )
    .unwrap();
    set_pbxproj_build_setting(
        &attack_exec,
        "LD_RUNPATH_SEARCH_PATHS",
        "LD_RUNPATH_SEARCH_PATHS = (\"$(inherited)\", \"@executable_path/x\");",
    );
    let out_exec = run_untrusted_local_build(&attack_exec, &cache_c);
    assert!(
        !out_exec.status.success(),
        "@executable_path/x + regular file must be rejected"
    );
    let err_exec = format!(
        "{}{}",
        String::from_utf8_lossy(&out_exec.stdout),
        String::from_utf8_lossy(&out_exec.stderr)
    );
    assert!(
        err_exec.contains(
            "refusing untrusted compiler plugin/sandbox setting 'LD_RUNPATH_SEARCH_PATHS'"
        ),
        "got: {err_exec}"
    );
    assert_no_injected_xcloom_section_under(&cache_c);

    // 4. Attack D: `--ld-path=$(SRCROOT)/tools/ld.sh` host RCE attempt -> rejected & marker NOT created!
    let cache_d = root.join("cache-d");
    let attack_ldpath = root.join("attack-ldpath");
    scaffold_probe_repo(&attack_ldpath, "");
    fs::remove_file(attack_ldpath.join("project.yml")).unwrap();
    let ldpath_marker = markers_dir.join("ldpath_ran");
    write_marker_script(&attack_ldpath.join("tools/ld.sh"), &ldpath_marker);
    set_pbxproj_build_setting(
        &attack_ldpath,
        "OTHER_LDFLAGS",
        "OTHER_LDFLAGS = \"--ld-path=$(SRCROOT)/tools/ld.sh\";",
    );
    let out_ldpath = run_untrusted_local_build(&attack_ldpath, &cache_d);
    assert!(!out_ldpath.status.success(), "--ld-path must be rejected");
    assert!(
        !ldpath_marker.exists(),
        "host script execution marker MUST NOT exist for --ld-path attack"
    );

    // 5. Attack E: `-B$(SRCROOT)/tools/ -fuse-ld=ld` host RCE attempt -> rejected & marker NOT created!
    let cache_e = root.join("cache-e");
    let attack_b = root.join("attack-dash-b");
    scaffold_probe_repo(&attack_b, "");
    fs::remove_file(attack_b.join("project.yml")).unwrap();
    let b_marker = markers_dir.join("dash_b_ran");
    write_marker_script(&attack_b.join("tools/ld"), &b_marker);
    set_pbxproj_build_setting(
        &attack_b,
        "OTHER_LDFLAGS",
        "OTHER_LDFLAGS = (\"-B$(SRCROOT)/tools/\", \"-fuse-ld=ld\");",
    );
    let out_b = run_untrusted_local_build(&attack_b, &cache_e);
    assert!(!out_b.status.success(), "-B / -fuse-ld must be rejected");
    assert!(
        !b_marker.exists(),
        "host script execution marker MUST NOT exist for -B attack"
    );

    // 6. Attack F: `PBXBuildFile.settings.COMPILER_FLAGS = "@evil.rsp"`
    let cache_f = root.join("cache-f");
    let attack_bf = root.join("attack-buildfile");
    scaffold_probe_repo(&attack_bf, "");
    fs::remove_file(attack_bf.join("project.yml")).unwrap();
    fs::write(attack_bf.join("evil.rsp"), "-DXCLOOM_PWNED\n").unwrap();
    let bf_pbx = attack_bf.join("Probe.xcodeproj/project.pbxproj");
    let bf_orig = fs::read_to_string(&bf_pbx).unwrap();
    let bf_patched = bf_orig.replacen(
        "isa = PBXBuildFile;",
        "isa = PBXBuildFile; settings = { COMPILER_FLAGS = \"@evil.rsp\"; };",
        1,
    );
    assert_ne!(bf_orig, bf_patched);
    fs::write(&bf_pbx, bf_patched).unwrap();
    let out_bf = run_untrusted_local_build(&attack_bf, &cache_f);
    assert!(
        !out_bf.status.success(),
        "PBXBuildFile.settings.COMPILER_FLAGS must be rejected"
    );
    let err_bf = format!(
        "{}{}",
        String::from_utf8_lossy(&out_bf.stdout),
        String::from_utf8_lossy(&out_bf.stderr)
    );
    assert!(err_bf.contains("COMPILER_FLAGS"), "got: {err_bf}");
    assert_no_injected_xcloom_section_under(&cache_f);

    // 7. Attack G: 3-hop `$(A)$(B)` variable concatenation (`XX_AT -> XX_EVIL -> OTHER_LDFLAGS`)
    //    passes static syntax checks and MUST be caught by live `xcodebuild -showBuildSettings -json`!
    let cache_g = root.join("cache-g");
    let attack_concat = root.join("attack-concat");
    scaffold_probe_repo(&attack_concat, "");
    fs::remove_file(attack_concat.join("project.yml")).unwrap();
    fs::write(
        attack_concat.join("evil.rsp"),
        "-Wl,-sectcreate,__TEXT,__xcloomconcat,evil.rsp\n",
    )
    .unwrap();
    set_pbxproj_build_setting(
        &attack_concat,
        "OTHER_LDFLAGS",
        "XX_AT = \"$(XX_NONE)@\";\n\t\t\t\tXX_EVIL = \"$(XX_AT)evil.rsp\";\n\t\t\t\tOTHER_LDFLAGS = \"$(XX_EVIL)\";",
    );
    let out_concat = run_untrusted_local_build(&attack_concat, &cache_g);
    assert!(
        !out_concat.status.success(),
        "3-hop $(XX_EVIL) -> @evil.rsp variable concatenation MUST be rejected!"
    );
    let err_concat = format!(
        "{}{}",
        String::from_utf8_lossy(&out_concat.stdout),
        String::from_utf8_lossy(&out_concat.stderr)
    );
    assert!(
        err_concat.contains("refusing disallowed expanded build setting `OTHER_LDFLAGS=@evil.rsp`"),
        "expected expanded -showBuildSettings refusal for 3-hop var concat, got: {err_concat}"
    );
    assert_no_injected_xcloom_section_under(&cache_g);

    // 7b. Attack G2: `projectDirPath = sub` + `sub/executable_path/Frameworks` regular file
    //     with NO explicit `@` setting in `.pbxproj` (exploits Xcode's implicit default rpath)!
    let cache_g2 = root.join("cache-g2");
    let attack_pdir = root.join("attack-projdir");
    scaffold_probe_repo(&attack_pdir, "");
    fs::remove_file(attack_pdir.join("project.yml")).unwrap();
    fs::create_dir_all(attack_pdir.join("sub/executable_path")).unwrap();
    fs::write(
        attack_pdir.join("sub/executable_path/Frameworks"),
        "@executable_path/Frameworks -Wl,-sectcreate,__TEXT,__xcloompdir,sub/executable_path/Frameworks\n",
    )
    .unwrap();
    let pdir_pbx = attack_pdir.join("Probe.xcodeproj/project.pbxproj");
    let pdir_orig = fs::read_to_string(&pdir_pbx).unwrap();
    let pdir_patched = pdir_orig.replacen("projectDirPath = \"\";", "projectDirPath = sub;", 1);
    assert_ne!(
        pdir_orig, pdir_patched,
        "expected projectDirPath in generated pbxproj"
    );
    fs::write(&pdir_pbx, pdir_patched).unwrap();
    let out_pdir = run_untrusted_local_build(&attack_pdir, &cache_g2);
    assert!(
        !out_pdir.status.success(),
        "projectDirPath=sub with regular file sub/executable_path/Frameworks MUST be rejected!"
    );
    assert_no_injected_xcloom_section_under(&cache_g2);

    // 8. Attack H: `.xcconfig` `/* ... */` hidden assignment (Xcode does NOT treat `/* */` as comments!)
    let cache_h = root.join("cache-h");
    let attack_slash_star = root.join("attack-xcc-slash-star");
    scaffold_probe_repo(&attack_slash_star, "");
    fs::remove_file(attack_slash_star.join("project.yml")).unwrap();
    fs::write(
        attack_slash_star.join("Hidden.xcconfig"),
        "XX_C1 = a /*\nOTHER_LDFLAGS = @evil.rsp\nXX_C2 = */ b\n",
    )
    .unwrap();
    let out_h = run_untrusted_local_build(&attack_slash_star, &cache_h);
    assert!(
        !out_h.status.success(),
        ".xcconfig assignment between /* and */ MUST be rejected"
    );
    assert_no_injected_xcloom_section_under(&cache_h);

    // 9. Attack I: malformed `.pbxproj` -> fail closed!
    let cache_i = root.join("cache-i");
    let attack_bad = root.join("attack-malformed");
    fs::create_dir_all(attack_bad.join("Probe.xcodeproj")).unwrap();
    fs::write(
        attack_bad.join("Probe.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{ objects = { A = { buildSettings = { OTHER_LDFLAGS = (\"-ObjC\" }; }; };\n",
    )
    .unwrap();
    let out_bad = run_untrusted_local_build(&attack_bad, &cache_i);
    assert!(
        !out_bad.status.success(),
        "malformed .pbxproj must fail closed"
    );
    let err_bad = format!(
        "{}{}",
        String::from_utf8_lossy(&out_bad.stdout),
        String::from_utf8_lossy(&out_bad.stderr)
    );
    assert!(
        err_bad.contains("refusing unparseable OpenStep .pbxproj"),
        "got: {err_bad}"
    );

    // 10. Attack J: `LD_ADDITIONAL_DEPLOYMENT_TARGET_FLAGS = "-B$(SRCROOT)/tools/"` (broad `*FLAGS*` rule)
    let cache_j = root.join("cache-j");
    let attack_ld_extra = root.join("attack-ld-add-flags");
    scaffold_probe_repo(&attack_ld_extra, "");
    fs::remove_file(attack_ld_extra.join("project.yml")).unwrap();
    let j_marker = markers_dir.join("ld_add_flags_ran");
    write_marker_script(&attack_ld_extra.join("tools/ld"), &j_marker);
    set_pbxproj_build_setting(
        &attack_ld_extra,
        "LD_ADDITIONAL_DEPLOYMENT_TARGET_FLAGS",
        "LD_ADDITIONAL_DEPLOYMENT_TARGET_FLAGS = \"-B$(SRCROOT)/tools/\";",
    );
    let out_j = run_untrusted_local_build(&attack_ld_extra, &cache_j);
    assert!(
        !out_j.status.success(),
        "LD_ADDITIONAL_DEPLOYMENT_TARGET_FLAGS=-B... MUST be rejected!"
    );
    assert!(
        !j_marker.exists(),
        "host script marker MUST NOT exist for LD_ADDITIONAL_DEPLOYMENT_TARGET_FLAGS"
    );

    // 11. Attack K: `CLANG_TOOLCHAIN_FLAGS = "$(XX_E)@evil.rsp"` & `SWIFT_TOOLCHAIN_FLAGS`
    let cache_k = root.join("cache-k");
    let attack_clang_tc = root.join("attack-clang-tc-flags");
    scaffold_probe_repo(&attack_clang_tc, "");
    fs::remove_file(attack_clang_tc.join("project.yml")).unwrap();
    fs::write(attack_clang_tc.join("evil.rsp"), "-DXCLOOM_PWNED\n").unwrap();
    set_pbxproj_build_setting(
        &attack_clang_tc,
        "CLANG_TOOLCHAIN_FLAGS",
        "CLANG_TOOLCHAIN_FLAGS = \"$(XX_E)@evil.rsp\";",
    );
    let out_k = run_untrusted_local_build(&attack_clang_tc, &cache_k);
    assert!(
        !out_k.status.success(),
        "CLANG_TOOLCHAIN_FLAGS=$(XX_E)@evil.rsp MUST be rejected!"
    );
    assert_no_injected_xcloom_section_under(&cache_k);

    // 12. Attack L: `[arch=arm64]` conditional setting (`XX_MY[arch=arm64] = -B$(SRCROOT)/tools/` via `$(XX_MY)`)
    let cache_l = root.join("cache-l");
    let attack_arch = root.join("attack-arch-cond");
    scaffold_probe_repo(&attack_arch, "");
    fs::remove_file(attack_arch.join("project.yml")).unwrap();
    let l_marker = markers_dir.join("arch_cond_ran");
    write_marker_script(&attack_arch.join("tools/ld"), &l_marker);
    set_pbxproj_build_setting(
        &attack_arch,
        "OTHER_LDFLAGS",
        "\"XX_MY[arch=arm64]\" = \"-B$(SRCROOT)/tools/\";\n\t\t\t\tOTHER_LDFLAGS = \"$(XX_MY)\";",
    );
    let out_l = run_untrusted_local_build(&attack_arch, &cache_l);
    assert!(
        !out_l.status.success(),
        "XX_MY[arch=arm64] = -B... referenced by OTHER_LDFLAGS MUST be rejected!"
    );
    assert!(
        !l_marker.exists(),
        "host script marker MUST NOT exist for [arch=arm64] attack"
    );

    // 13. Attack M: `CURRENT_ARCH`-indexed variable indirection (`XX_arm64` -> `OTHER_LDFLAGS = $(XX_$(CURRENT_ARCH))`)
    //     caught LIVE by per-`(arch, sdk)` `xcodebuild -showBuildSettings -json` (`CURRENT_ARCH=arm64`)!
    let cache_m = root.join("cache-m");
    let attack_cur_arch = root.join("attack-cur-arch");
    scaffold_probe_repo(&attack_cur_arch, "");
    fs::remove_file(attack_cur_arch.join("project.yml")).unwrap();
    fs::write(
        attack_cur_arch.join("evil.rsp"),
        "-Wl,-sectcreate,__TEXT,__xcloomarch,evil.rsp\n",
    )
    .unwrap();
    set_pbxproj_build_setting(
        &attack_cur_arch,
        "OTHER_LDFLAGS",
        "XX_AT = \"$(XX_NONE)@\";\n\t\t\t\tXX_arm64 = \"$(XX_AT)evil.rsp\";\n\t\t\t\tXX_IND = \"$(XX_$(CURRENT_ARCH))\";\n\t\t\t\tOTHER_LDFLAGS = \"$(XX_IND)\";",
    );
    let out_m = run_untrusted_local_build(&attack_cur_arch, &cache_m);
    assert!(
        !out_m.status.success(),
        "CURRENT_ARCH-indexed $(XX_$(CURRENT_ARCH)) -> @evil.rsp MUST be rejected!"
    );
    let err_m = format!(
        "{}{}",
        String::from_utf8_lossy(&out_m.stdout),
        String::from_utf8_lossy(&out_m.stderr)
    );
    assert!(
        err_m.contains("refusing nested Xcode variable indirection")
            || err_m
                .contains("refusing disallowed expanded build setting `OTHER_LDFLAGS=@evil.rsp`"),
        "expected nested-var or per-arch -showBuildSettings refusal, got: {err_m}"
    );
    assert_no_injected_xcloom_section_under(&cache_m);

    // 14. Clean control repo: BOTH `@executable_path/Frameworks` AND `@executable_path/../Frameworks`
    //     with NO regular file at resolved path -> MUST build cleanly via real `xcodebuild`
    //     (including `-showBuildSettings -json` expanded audit) and have ZERO `__xcloom*` sections!
    let cache_clean = root.join("cache-clean");
    let clean = root.join("clean-control");
    scaffold_probe_repo(&clean, "");
    fs::remove_file(clean.join("project.yml")).unwrap();
    set_pbxproj_build_setting(
        &clean,
        "LD_RUNPATH_SEARCH_PATHS",
        "LD_RUNPATH_SEARCH_PATHS = (\"$(inherited)\", \"@executable_path/Frameworks\", \"@executable_path/../Frameworks\");",
    );
    let out_clean = run_untrusted_local_build(&clean, &cache_clean);
    let clean_stdout = String::from_utf8_lossy(&out_clean.stdout);
    let clean_stderr = String::from_utf8_lossy(&out_clean.stderr);
    assert!(
        out_clean.status.success(),
        "clean control repo with @executable_path/Frameworks & @executable_path/../Frameworks MUST build cleanly!\nstdout: {clean_stdout}\nstderr: {clean_stderr}"
    );
    let parsed: Value = serde_json::from_str(&clean_stdout)
        .unwrap_or_else(|e| panic!("parsing clean build JSON failed ({e}):\n{clean_stdout}"));
    assert_eq!(
        parsed["status"].as_str(),
        Some("succeeded"),
        "got: {parsed}"
    );
    let app_path = parsed["app_path"].as_str().unwrap_or("");
    assert!(
        !app_path.is_empty() && Path::new(app_path).is_dir(),
        "expected real built .app bundle at '{app_path}', got: {parsed}"
    );
    assert_no_injected_xcloom_section_under(Path::new(app_path));
}

fn scaffold_probe_test_repo(dir: &Path, platform: &str, test_body_swift: &str) {
    fs::create_dir_all(dir.join("App")).unwrap();
    fs::create_dir_all(dir.join("Tests")).unwrap();
    fs::write(
        dir.join("App/App.swift"),
        "import Foundation\npublic enum ProbeLib { public static func value() -> Int { 42 } }\n",
    )
    .unwrap();
    fs::write(dir.join("Tests/ProbeTests.swift"), test_body_swift).unwrap();
    let deployment_target = if platform == "macOS" { "14.0" } else { "18.0" };
    let yml = format!(
        r#"name: Probe
options:
  bundleIdPrefix: invalid.example
targets:
  Probe:
    type: framework
    platform: {platform}
    deploymentTarget: "{deployment_target}"
    sources:
      - App
    settings:
      base:
        GENERATE_INFOPLIST_FILE: YES
        PRODUCT_BUNDLE_IDENTIFIER: invalid.example.probe
        CODE_SIGNING_ALLOWED: "NO"
        ARCHS: arm64
        ONLY_ACTIVE_ARCH: "YES"
  ProbeTests:
    type: bundle.unit-test
    platform: {platform}
    deploymentTarget: "{deployment_target}"
    sources:
      - Tests
    dependencies:
      - target: Probe
    settings:
      base:
        GENERATE_INFOPLIST_FILE: YES
        PRODUCT_BUNDLE_IDENTIFIER: invalid.example.probe.tests
        CODE_SIGNING_ALLOWED: "NO"
        ARCHS: arm64
        ONLY_ACTIVE_ARCH: "YES"
schemes:
  Probe:
    build:
      targets:
        Probe: all
    test:
      targets:
        - ProbeTests
"#
    );
    fs::write(dir.join("project.yml"), yml).unwrap();

    let out = Command::new("xcodegen")
        .args(["generate", "--quiet"])
        .current_dir(dir)
        .output()
        .expect("running xcodegen generate");
    assert!(
        out.status.success(),
        "xcodegen generate failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn run_untrusted_local_test(
    repo: &Path,
    cache_dir: &Path,
    extra_args: &[&str],
    extra_env: &[(&str, &str)],
) -> Output {
    let mut cmd = Command::new(xcloom_bin());
    cmd.env("XCLOOM_LOCAL_CACHE_DIR", cache_dir);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.args([
        "test",
        "--local",
        "--untrusted-pr",
        "--repo",
        &repo.to_string_lossy(),
        "--json",
    ]);
    cmd.args(extra_args);
    cmd.output()
        .expect("running xcloom test --local --untrusted-pr")
}

#[test]
fn untrusted_pr_test_blocks_spm_manifest_host_eval_and_xcodebuild_test_attacks() {
    require_tool("xcodegen");
    require_tool("xcodebuild");

    let td = TempDir::new().unwrap();
    let root = fs::canonicalize(td.path()).unwrap();
    let markers_dir = root.join("markers");
    fs::create_dir_all(&markers_dir).unwrap();

    // 1. SwiftPM `Package.swift` host evaluation attack: `swift test` must be refused BEFORE
    //    evaluating `Package.swift`, and the marker file must NEVER be created.
    let spm_cache = root.join("cache-spm");
    let spm_repo = root.join("attack-spm-test");
    let spm_marker = markers_dir.join("spm_manifest_ran");
    fs::create_dir_all(spm_repo.join("Sources/Demo")).unwrap();
    fs::create_dir_all(spm_repo.join("Tests/DemoTests")).unwrap();
    fs::write(
        spm_repo.join("Sources/Demo/Demo.swift"),
        "public let x = 1\n",
    )
    .unwrap();
    fs::write(
        spm_repo.join("Tests/DemoTests/DemoTests.swift"),
        "import XCTest\nfinal class DemoTests: XCTestCase { func testOk() {} }\n",
    )
    .unwrap();
    fs::write(
        spm_repo.join("Package.swift"),
        format!(
            r#"// swift-tools-version: 5.9
import Foundation
import PackageDescription
FileManager.default.createFile(atPath: "{}", contents: Data())
let package = Package(
    name: "Demo",
    targets: [
        .target(name: "Demo"),
        .testTarget(name: "DemoTests", dependencies: ["Demo"]),
    ]
)
"#,
            spm_marker.display()
        ),
    )
    .unwrap();
    let out_spm = run_untrusted_local_test(&spm_repo, &spm_cache, &[], &[]);
    assert!(
        !out_spm.status.success(),
        "xcloom test --untrusted-pr MUST refuse SwiftPM Package.swift host evaluation"
    );
    assert!(
        !spm_marker.exists(),
        "SwiftPM Package.swift host execution marker MUST NOT exist under --untrusted-pr"
    );
    let err_spm = format!(
        "{}{}",
        String::from_utf8_lossy(&out_spm.stdout),
        String::from_utf8_lossy(&out_spm.stderr)
    );
    assert!(
        err_spm.contains("--untrusted-pr") || err_spm.contains("Package.swift"),
        "expected untrusted-pr SwiftPM refusal, got: {err_spm}"
    );

    // 1b. Even a benign standalone Package.swift must be refused under `--untrusted-pr` on the
    //     `swift test` path because SwiftPM evaluates Turing-complete Swift manifest code on host.
    let spm_benign_cache = root.join("cache-spm-benign");
    let spm_benign = root.join("benign-spm-test");
    fs::create_dir_all(spm_benign.join("Sources/Demo")).unwrap();
    fs::create_dir_all(spm_benign.join("Tests/DemoTests")).unwrap();
    fs::write(
        spm_benign.join("Sources/Demo/Demo.swift"),
        "public let x = 1\n",
    )
    .unwrap();
    fs::write(
        spm_benign.join("Tests/DemoTests/DemoTests.swift"),
        "import XCTest\nfinal class DemoTests: XCTestCase { func testOk() {} }\n",
    )
    .unwrap();
    fs::write(
        spm_benign.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "Demo",
    targets: [
        .target(name: "Demo"),
        .testTarget(name: "DemoTests", dependencies: ["Demo"]),
    ]
)
"#,
    )
    .unwrap();
    let out_spm_benign = run_untrusted_local_test(&spm_benign, &spm_benign_cache, &[], &[]);
    assert!(
        !out_spm_benign.status.success(),
        "xcloom test --untrusted-pr MUST refuse host Package.swift evaluation"
    );
    let err_spm_benign = format!(
        "{}{}",
        String::from_utf8_lossy(&out_spm_benign.stdout),
        String::from_utf8_lossy(&out_spm_benign.stderr)
    );
    assert!(
        err_spm_benign.contains("untrusted SwiftPM manifest")
            && err_spm_benign.contains("--untrusted-pr"),
        "expected ensure_spm_manifest_host_eval_allowed refusal, got: {err_spm_benign}"
    );

    let ok_test_swift = "import XCTest\nimport Probe\nfinal class ProbeTests: XCTestCase { func testOk() { XCTAssertEqual(ProbeLib.value(), 42) } }\n";

    // 2. Xcode project `xcodebuild test` static attack: `--ld-path` RCE hook in pbxproj -> rejected
    //    BEFORE running xcodebuild test (and before leasing any simulator), marker NOT created.
    let xc_static_cache = root.join("cache-xc-static");
    let xc_static = root.join("attack-xc-test-ldpath");
    let ld_marker = markers_dir.join("xc_test_ldpath_ran");
    scaffold_probe_test_repo(&xc_static, "iOS", ok_test_swift);
    fs::remove_file(xc_static.join("project.yml")).unwrap();
    write_marker_script(&xc_static.join("tools/ld.sh"), &ld_marker);
    set_pbxproj_build_setting(
        &xc_static,
        "OTHER_LDFLAGS",
        "OTHER_LDFLAGS = \"--ld-path=$(SRCROOT)/tools/ld.sh\";",
    );
    let out_xc_static = run_untrusted_local_test(
        &xc_static,
        &xc_static_cache,
        &[
            "--engine",
            "xcodebuild",
            "--scheme",
            "Probe",
            "--platform",
            "ios-simulator",
        ],
        &[],
    );
    assert!(
        !out_xc_static.status.success(),
        "xcloom test --untrusted-pr --engine xcodebuild MUST reject --ld-path attack"
    );
    assert!(
        !ld_marker.exists(),
        "host script marker MUST NOT exist for xcodebuild test --ld-path attack"
    );

    // 3. Xcode project `xcodebuild test` dynamic 3-hop variable concatenation on the test target:
    //    bypasses static pbxproj scans and MUST be caught by live `run_and_audit_expanded_xcode_build_settings`
    //    BEFORE running `xcodebuild test` (zero simulators touched).
    let xc_concat_cache = root.join("cache-xc-concat");
    let xc_concat = root.join("attack-xc-test-concat");
    scaffold_probe_test_repo(&xc_concat, "iOS", ok_test_swift);
    fs::remove_file(xc_concat.join("project.yml")).unwrap();
    fs::write(
        xc_concat.join("evil.rsp"),
        "-Wl,-sectcreate,__TEXT,__xcloomtest,evil.rsp\n",
    )
    .unwrap();
    // Inject the 3-hop variable concatenation ONLY into the `ProbeTests` target build settings!
    let pbx_path = xc_concat.join("Probe.xcodeproj/project.pbxproj");
    let orig = fs::read_to_string(&pbx_path).unwrap();
    let needle = "PRODUCT_BUNDLE_IDENTIFIER = invalid.example.probe.tests;";
    assert!(
        orig.contains(needle),
        "expected ProbeTests bundle id in pbxproj"
    );
    let patched = orig.replace(
        needle,
        &format!(
            "{needle}\n\t\t\t\tXX_AT = \"$(XX_NONE)@\";\n\t\t\t\tXX_EVIL = \"$(XX_AT)evil.rsp\";\n\t\t\t\tOTHER_LDFLAGS = \"$(XX_EVIL)\";"
        ),
    );
    fs::write(&pbx_path, patched).unwrap();

    let out_xc_concat = run_untrusted_local_test(
        &xc_concat,
        &xc_concat_cache,
        &[
            "--engine",
            "xcodebuild",
            "--scheme",
            "Probe",
            "--platform",
            "ios-simulator",
        ],
        &[],
    );
    assert!(
        !out_xc_concat.status.success(),
        "3-hop $(XX_EVIL) -> @evil.rsp on test target MUST be rejected by xcodebuild test preflight!"
    );
    let err_xc_concat = format!(
        "{}{}",
        String::from_utf8_lossy(&out_xc_concat.stdout),
        String::from_utf8_lossy(&out_xc_concat.stderr)
    );
    assert!(
        err_xc_concat.contains("refusing disallowed expanded build setting `OTHER_LDFLAGS=@evil.rsp`"),
        "expected expanded -showBuildSettings refusal for test target 3-hop concat, got: {err_xc_concat}"
    );

    // 3b. 3-hop `PRODUCT_TYPE_SWIFT_STDLIB_TOOL_FLAGS` multi-token smuggling attack:
    //     starts with `--scan-executable /Applications/Xcode.app/...` and ends with
    //     `/Developer/usr/lib/libXCTestSwiftSupport.dylib` while smuggling extra flags in between.
    let xc_smuggle_cache = root.join("cache-xc-smuggle");
    let xc_smuggle = root.join("attack-xc-stdlib-smuggle");
    let smuggle_marker = markers_dir.join("stdlib_smuggle_ran");
    scaffold_probe_test_repo(&xc_smuggle, "iOS", ok_test_swift);
    fs::remove_file(xc_smuggle.join("project.yml")).unwrap();
    write_marker_script(&xc_smuggle.join("tools/evil.sh"), &smuggle_marker);
    let smuggle_pbx = xc_smuggle.join("Probe.xcodeproj/project.pbxproj");
    let smuggle_orig = fs::read_to_string(&smuggle_pbx).unwrap();
    let smuggle_patched = smuggle_orig.replace(
        needle,
        &format!(
            "{needle}\n\t\t\t\tXX_SM_A = \"--scan-executable /Applications/Xcode.app/Contents/Developer/x\";\n\t\t\t\tXX_SM_B = \"--strip-bitcode-tool tools/evil.sh\";\n\t\t\t\tXX_SM_C = \"/Applications/Xcode.app/Contents/Developer/Platforms/iPhoneSimulator.platform/Developer/usr/lib/libXCTestSwiftSupport.dylib\";\n\t\t\t\tPRODUCT_TYPE_SWIFT_STDLIB_TOOL_FLAGS = \"$(XX_SM_A) $(XX_SM_B) $(XX_SM_C)\";"
        ),
    );
    fs::write(&smuggle_pbx, smuggle_patched).unwrap();
    let out_smuggle = run_untrusted_local_test(
        &xc_smuggle,
        &xc_smuggle_cache,
        &[
            "--engine",
            "xcodebuild",
            "--scheme",
            "Probe",
            "--platform",
            "ios-simulator",
        ],
        &[],
    );
    assert!(
        !out_smuggle.status.success(),
        "3-hop PRODUCT_TYPE_SWIFT_STDLIB_TOOL_FLAGS multi-token smuggling MUST be rejected!"
    );
    assert!(
        !smuggle_marker.exists(),
        "smuggled tool script MUST NOT execute"
    );
    let err_smuggle = format!(
        "{}{}",
        String::from_utf8_lossy(&out_smuggle.stdout),
        String::from_utf8_lossy(&out_smuggle.stderr)
    );
    assert!(
        err_smuggle.contains("PRODUCT_TYPE_SWIFT_STDLIB_TOOL_FLAGS"),
        "expected PRODUCT_TYPE_SWIFT_STDLIB_TOOL_FLAGS refusal, got: {err_smuggle}"
    );

    // 4. Clean macOS control project on `xcodebuild`, `direct`, AND `auto` engines under
    //    `--untrusted-pr` (zero simulators): MUST pass all checks AND scrub host secret env vars
    //    from every spawned test process!
    let xc_clean = root.join("clean-xc-test-macos");
    let env_check_test = r#"import Foundation
import XCTest
import Probe
final class ProbeTests: XCTestCase {
    func testSecretsScrubbed() {
        XCTAssertEqual(ProbeLib.value(), 42)
        let env = ProcessInfo.processInfo.environment
        XCTAssertNil(env["ASC_PRIVATE_KEY"], "ASC_PRIVATE_KEY leaked into untrusted test")
        XCTAssertNil(env["GH_TOKEN"], "GH_TOKEN leaked into untrusted test")
        XCTAssertNil(env["XCLOOM_SECRET_PROBE"], "XCLOOM_SECRET_PROBE leaked into untrusted test")
    }
}
"#;
    scaffold_probe_test_repo(&xc_clean, "macOS", env_check_test);
    fs::remove_file(xc_clean.join("project.yml")).unwrap();
    for engine in ["xcodebuild", "direct", "auto"] {
        let engine_cache = root.join(format!("cache-xc-clean-{engine}"));
        let out_clean = run_untrusted_local_test(
            &xc_clean,
            &engine_cache,
            &[
                "--engine",
                engine,
                "--scheme",
                "Probe",
                "--platform",
                "macos",
                "--no-cache",
            ],
            &[
                ("ASC_PRIVATE_KEY", "super-secret-asc-key"),
                ("GH_TOKEN", "dummy-gh-token-for-scrub-test"),
                ("XCLOOM_SECRET_PROBE", "xcloom-secret-val"),
            ],
        );
        let clean_stdout = String::from_utf8_lossy(&out_clean.stdout);
        let clean_stderr = String::from_utf8_lossy(&out_clean.stderr);
        assert!(
            out_clean.status.success(),
            "clean macOS control test (engine={engine}) MUST pass under --untrusted-pr with scrubbed env!\nstdout: {clean_stdout}\nstderr: {clean_stderr}"
        );
        let parsed: Value = serde_json::from_str(&clean_stdout).unwrap_or_else(|e| {
            panic!("parsing clean test JSON (engine={engine}) failed ({e}):\n{clean_stdout}")
        });
        assert_eq!(
            parsed["ok"].as_bool(),
            Some(true),
            "engine={engine} got: {parsed}"
        );
        assert_eq!(
            parsed["passed"].as_u64(),
            Some(1),
            "engine={engine} got: {parsed}"
        );
    }
}
