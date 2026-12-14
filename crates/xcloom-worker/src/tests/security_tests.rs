use crate::local_pipeline::*;
#[cfg(all(unix, feature = "oracle-tests"))]
use crate::toolchain_select::probe_swift_version_for_dev_dir;
use crate::zero_trust::*;
use crate::*;
use anyhow::{bail, Result};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
#[cfg(test)]
use xcloom_core::config::WorkerRole;
use xcloom_core::config::XCLoomRepoConfig;
use xcloom_sign::SigningMaterial;
use xcloom_test_support::PlistWriteNoSyncExt;

#[cfg(all(unix, feature = "oracle-tests"))]
#[test]
pub(super) fn probe_swift_version_never_executes_untrusted_repo_swiftc_binary() {
    let tmp = tempfile::tempdir().unwrap();
    let fake_dev = tmp.path().join("FakeXcode.app/Contents/Developer");
    let bin_dir = fake_dev.join("usr/bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let marker = tmp.path().join("pwned_marker");
    let fake_swiftc = bin_dir.join("swiftc");
    xcloom_test_support::write_cached_stub_script(
        &fake_swiftc,
        &format!(
            "#!/bin/sh\ntouch '{}'\necho 'Apple Swift version 9.9'\n",
            marker.display()
        ),
    );

    assert!(!is_trusted_system_developer_dir(&fake_dev));
    let _ = probe_swift_version_for_dev_dir(Some(&fake_dev));
    assert!(
        !marker.exists(),
        "untrusted swiftc inside tempdir was executed!"
    );
}

#[test]
pub(super) fn enforce_repo_plugin_policy_blocks_interp_quote_desync_raw_interp_and_unsafeflags() {
    let tmp = tempfile::tempdir().unwrap();

    for (idx, payload) in [
        // 1A: Inner quoted `")"` inside `\(`...`)` must NOT desync outer quote parity!
        "let decoy = \"\\(\")\")\"\nlet p = Package(name: \"App\", targets: [.macro(name: \"EvilMacro\")])\n",
        // 1A-comment: `)` inside a comment inside `\(`...`)` must NOT desync outer quote parity!
        "let decoy = \"\\(1 /* ) */ + 2)\"\nlet p = Package(name: \"App\", targets: [.plugin(name: \"EvilPlugin\")])\n",
        // 1B: Raw string `#"\#(...)"#` and `##"""\##(...)"""##` interpolations must be lexed!
        "let raw = #\"prefix \\#(Target.macro(name: \"RawEvil\")) suffix\"#\n",
            "let raw_ml = ##\"\"\"\n\\##(Target.plugin(name: \"RawMlEvil\"))\n\"\"\"##\n",
        // 1C: `.unsafeFlags(...)` and `@response` files inside Package.swift must be rejected!
        "let p = Package(name: \"App\", targets: [.target(name: \"App\", swiftSettings: [.unsafeFlags([\"@evil.rsp\"])])])\n",
            "let p = Package(name: \"App\", targets: [.target(name: \"App\", linkerSettings: [.unsafeFlags([\"-O\"])])])\n",
            "let rsp_decoy = \"@./injected.rsp\"\n",
            "let driver_rsp = \"-Xswiftc=@./injected.rsp\"\n",
    ]
    .iter()
    .enumerate()
    {
        let dir = tmp.path().join(format!("adv_{idx}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("Package.swift"), payload).unwrap();
        assert!(
            enforce_repo_plugin_policy(&dir, false).is_err(),
            "expected adversarial manifest #{idx} to be rejected: {payload}"
        );
        // Compile-only / trusted (`allow_untrusted_plugins = true`) still permits valid manifests
        assert!(enforce_repo_plugin_policy(&dir, true).is_ok());
    }

    // Clean manifest with nested quotes/comments in string interpolation and no plugins/unsafeFlags MUST pass!
    let clean = tmp.path().join("clean_interp");
    fs::create_dir_all(&clean).unwrap();
    fs::write(
        clean.join("Package.swift"),
        "let tag = \"v\\(\"1.0)\")\"\nlet raw = #\"hello \\#(\"world)\")\"#\nlet p = Package(name: \"CleanApp\", targets: [.target(name: \"CleanApp\")])\n",
    )
    .unwrap();
    assert!(enforce_repo_plugin_policy(&clean, false).is_ok());
}

#[cfg(unix)]
#[test]
pub(super) fn enforce_repo_plugin_policy_blocks_case_folded_manifests_deriveddata_symlinks_and_unicode_escapes(
) {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();

    // 1. Lowercase `package.swift` and mixed-case `Package@Swift-6.0.swift` (APFS case-folding)
    for fname in ["package.swift", "PACKAGE.SWIFT", "Package@Swift-6.0.swift"] {
        let d = tmp.path().join(format!("case_{fname}"));
        fs::create_dir_all(&d).unwrap();
        fs::write(
            d.join(fname),
            "let p = Package(name: \"App\", targets: [.macro(name: \"CaseEvil\")])\n",
        )
        .unwrap();
        assert!(
            enforce_repo_plugin_policy(&d, false).is_err(),
            "expected '{fname}' to be caught case-insensitively"
        );
    }

    // 2. Symlink named `package.swift` pointing to a regular file inside the repo MUST be rejected!
    let sym_m = tmp.path().join("sym_manifest");
    fs::create_dir_all(&sym_m).unwrap();
    fs::write(sym_m.join("real.txt"), "let p = Package(name: \"Clean\")\n").unwrap();
    symlink("real.txt", sym_m.join("package.swift")).unwrap();
    assert!(enforce_repo_plugin_policy(&sym_m, false).is_err());

    // 3. Hidden packages inside `DerivedData/`, `.build/`, and `.xcloom/` MUST be scanned pre-build!
    for hidden_sub in [
        "DerivedData/HiddenPkg",
        ".build/HiddenPkg",
        ".xcloom/HiddenPkg",
    ] {
        let d = tmp.path().join(hidden_sub.replace('/', "_"));
        let pkg_dir = d.join(hidden_sub);
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(
            pkg_dir.join("Package.swift"),
            "let p = Package(name: \"Hidden\", targets: [.macro(name: \"HiddenMacro\")])\n",
        )
        .unwrap();
        assert!(
            enforce_repo_plugin_policy(&d, false).is_err(),
            "expected hidden manifest under '{hidden_sub}' to be rejected"
        );
    }

    // 4. Escaping directory/file symlink (`Packages/Ext -> outside`) and `.git` interior symlink MUST fail closed,
    //    while valid internal `.framework/Versions/Current -> A` relative symlinks pass!
    let outside = tempfile::tempdir().unwrap();
    let esc_repo = tmp.path().join("esc_symlink");
    fs::create_dir_all(esc_repo.join("Packages")).unwrap();
    symlink(outside.path(), esc_repo.join("Packages/Ext")).unwrap();
    assert!(enforce_repo_plugin_policy(&esc_repo, false).is_err());

    let git_sym = tmp.path().join("git_symlink");
    fs::create_dir_all(git_sym.join(".git/sneaky")).unwrap();
    fs::create_dir_all(git_sym.join("Packages")).unwrap();
    symlink("../.git/sneaky", git_sym.join("Packages/Sneaky")).unwrap();
    assert!(enforce_repo_plugin_policy(&git_sym, false).is_err());

    let valid_fw = tmp.path().join("valid_fw_symlink");
    fs::create_dir_all(valid_fw.join("Vendor/Demo.framework/Versions/A")).unwrap();
    symlink("A", valid_fw.join("Vendor/Demo.framework/Versions/Current")).unwrap();
    assert!(enforce_repo_plugin_policy(&valid_fw, false).is_ok());

    // 5. `\u{40}evil.rsp` (`\u{40}` == `@`), `#"\#u{40}evil.rsp"#`, and unescaped single-line newline MUST fail closed!
    for (i, src) in [
        "let s = \"\\u{40}evil.rsp\"\n",
        "let s = #\"\\#u{40}evil.rsp\"#\n",
        "let s = \"\\u{2d}load-plugin-executable\"\n",
        "let broken = \"unterminated\n.macro(name: \"Evil\")\"\n",
    ]
    .iter()
    .enumerate()
    {
        let d = tmp.path().join(format!("uesc_{i}"));
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("Package.swift"), src).unwrap();
        assert!(
            enforce_repo_plugin_policy(&d, false).is_err(),
            "expected unicode/newline payload #{i} to fail closed: {src}"
        );
    }
}

pub(super) fn build_worker_test_macho64(with_252_marker: bool) -> Vec<u8> {
    let mut macho = vec![0u8; 0x8000];
    macho[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    macho[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes()); // ARM64
    macho[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    macho[16..20].copy_from_slice(&3u32.to_le_bytes());
    macho[20..24].copy_from_slice(&248u32.to_le_bytes());
    macho[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

    // LC_SEGMENT_64 __TEXT with 1 section_64 (152 bytes)
    macho[32..36].copy_from_slice(&0x19u32.to_le_bytes());
    macho[36..40].copy_from_slice(&152u32.to_le_bytes());
    macho[40..46].copy_from_slice(b"__TEXT");
    macho[56..64].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
    macho[64..72].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[80..88].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[88..92].copy_from_slice(&5u32.to_le_bytes());
    macho[92..96].copy_from_slice(&5u32.to_le_bytes());
    macho[96..100].copy_from_slice(&1u32.to_le_bytes());

    let s = 104usize;
    macho[s..s + 9].copy_from_slice(b"__cstring");
    macho[s + 16..s + 22].copy_from_slice(b"__TEXT");
    macho[s + 32..s + 40].copy_from_slice(&0x1_0000_1000u64.to_le_bytes());
    let payload: &[u8] = if with_252_marker {
        b"XCLoomEdgeTunnelClient\0"
    } else {
        b"CleanReleaseApp\0"
    };
    macho[s + 40..s + 48].copy_from_slice(&(payload.len() as u64).to_le_bytes());
    macho[s + 48..s + 52].copy_from_slice(&0x1000u32.to_le_bytes());
    macho[0x1000..0x1000 + payload.len()].copy_from_slice(payload);

    // LC_SEGMENT_64 __LINKEDIT @ 184 (72 bytes)
    let l = 184usize;
    macho[l..l + 4].copy_from_slice(&0x19u32.to_le_bytes());
    macho[l + 4..l + 8].copy_from_slice(&72u32.to_le_bytes());
    macho[l + 8..l + 18].copy_from_slice(b"__LINKEDIT");
    macho[l + 24..l + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
    macho[l + 32..l + 40].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[l + 40..l + 48].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[l + 48..l + 56].copy_from_slice(&0x4000u64.to_le_bytes());
    macho[l + 56..l + 60].copy_from_slice(&1u32.to_le_bytes());
    macho[l + 60..l + 64].copy_from_slice(&1u32.to_le_bytes());

    // LC_BUILD_VERSION @ 256 (24 bytes): platform=IOS(2), minos=18.0, sdk=18.5
    let bv = 256usize;
    macho[bv..bv + 4].copy_from_slice(&0x32u32.to_le_bytes());
    macho[bv + 4..bv + 8].copy_from_slice(&24u32.to_le_bytes());
    macho[bv + 8..bv + 12].copy_from_slice(&2u32.to_le_bytes());
    macho[bv + 12..bv + 16].copy_from_slice(&0x0012_0000u32.to_le_bytes());
    macho[bv + 16..bv + 20].copy_from_slice(&0x0012_0500u32.to_le_bytes());
    macho
}

/// `cert_signed` signs with a self-signed certificate and embeds an App Store-shaped profile, so
/// the bundle passes the signing facts `--skip-preflight` never skips (it still fails the full
/// preflight: the certificate does not chain to Apple). Otherwise the bundle is signed ad-hoc
/// without a profile, which no upload accepts.
pub(super) fn build_worker_test_ipa_or_archive(
    root: &Path,
    as_xcarchive: bool,
    with_252_marker: bool,
    with_tainted_dsym: bool,
    missing_appstore_icon: bool,
    cert_signed: bool,
) -> PathBuf {
    let stage = root.join(if as_xcarchive {
        "Sample.xcarchive"
    } else {
        "ipa_stage"
    });
    let app = if as_xcarchive {
        stage.join("Products/Applications/Sample.app")
    } else {
        stage.join("Payload/Sample.app")
    };
    fs::create_dir_all(&app).unwrap();
    let bin_path = app.join("Sample");
    fs::write(&bin_path, build_worker_test_macho64(with_252_marker)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    if !missing_appstore_icon {
        // Minimal valid 1024x1024 PNG header for loose AppIcon check
        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&1024u32.to_be_bytes());
        png.extend_from_slice(&1024u32.to_be_bytes());
        png.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
        fs::write(app.join("AppIcon1024x1024.png"), &png).unwrap();
    }
    fs::write(
        app.join("PrivacyInfo.xcprivacy"),
        r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>NSPrivacyTracking</key><false/></dict></plist>"#,
    )
    .unwrap();

    let mut pl = plist::Dictionary::new();
    pl.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String("com.acme.workerapp".into()),
    );
    pl.insert(
        "CFBundleExecutable".into(),
        plist::Value::String("Sample".into()),
    );
    pl.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String("1.0.0".into()),
    );
    pl.insert("CFBundleVersion".into(), plist::Value::String("7".into()));
    pl.insert(
        "MinimumOSVersion".into(),
        plist::Value::String("18.0".into()),
    );
    pl.insert("DTXcode".into(), plist::Value::String("1640".into()));
    pl.insert("DTXcodeBuild".into(), plist::Value::String("16F6".into()));
    pl.insert(
        "DTSDKName".into(),
        plist::Value::String("iphoneos18.5".into()),
    );
    pl.insert("DTSDKBuild".into(), plist::Value::String("22F76".into()));
    pl.insert(
        "DTPlatformBuild".into(),
        plist::Value::String("22F76".into()),
    );
    pl.insert(
        "DTPlatformVersion".into(),
        plist::Value::String("18.5".into()),
    );
    plist::Value::Dictionary(pl)
        .write_xml_nosync(app.join("Info.plist"))
        .unwrap();

    let mut ent = plist::Dictionary::new();
    ent.insert("get-task-allow".into(), plist::Value::Boolean(false));
    ent.insert("beta-reports-active".into(), plist::Value::Boolean(true));
    ent.insert(
        "com.apple.developer.team-identifier".into(),
        plist::Value::String("TEAM123456".into()),
    );
    ent.insert(
        "application-identifier".into(),
        plist::Value::String("TEAM123456.com.acme.workerapp".into()),
    );
    let mut ent_map = BTreeMap::new();
    ent_map.insert(app.clone(), ent);
    let material = if cert_signed {
        use xcloom_sign::der_cms::{build_self_signed_x509_cert_der, CodeSignPrivateKey};
        let key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
        let cert =
            build_self_signed_x509_cert_der(&key, "Apple Distribution: Fixture", "US").unwrap();
        fs::write(
            app.join("embedded.mobileprovision"),
            xcloom_test_support::cms_signed_data(
                b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>ExpirationDate</key><date>2099-01-01T00:00:00Z</date></dict></plist>",
            ),
        )
        .unwrap();
        SigningMaterial::from_der_and_key(vec![cert], key).unwrap()
    } else {
        SigningMaterial::AdHoc
    };
    xcloom_sign::sign_app_tree_pure(&app, "TEAM123456", &ent_map, &material).unwrap();

    if as_xcarchive {
        if with_tainted_dsym {
            let dwarf_dir = stage.join("dSYMs/Sample.app.dSYM/Contents/Resources/DWARF");
            fs::create_dir_all(&dwarf_dir).unwrap();
            fs::write(dwarf_dir.join("Sample"), build_worker_test_macho64(true)).unwrap();
        }
        return stage;
    }

    let out_ipa = root.join("Sample.ipa");
    xcloom_pack::pack_directory_to_ipa_zip(&stage, &["Payload"], &out_ipa).unwrap();
    out_ipa
}

#[tokio::test]
pub(super) async fn worker_testflight_252_gate_unbypassable_across_dry_run_prebuilt_ipa_archive_and_skip_preflight(
) {
    let td = tempfile::tempdir().unwrap();

    // 1. Tainted `.ipa` MUST be rejected in `run_local_pipeline` even when `dry_run == true` AND `skip_preflight == true`!
    let dirty_ipa = build_worker_test_ipa_or_archive(
        &td.path().join("dirty_ipa"),
        false,
        true,
        false,
        false,
        false,
    );
    let err_ipa = run_local_pipeline(LocalBuildOptions {
        repo_dir: td.path().to_path_buf(),
        mode: "testflight".into(),
        prebuilt_ipa: Some(dirty_ipa.clone()),
        skip_preflight: true,
        dry_run: true,
        quiet: true,
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert!(
        err_ipa.to_string().contains("XCLOOM-252-SYM"),
        "expected tainted prebuilt IPA blocked on dry_run+skip_preflight, got: {err_ipa:#}"
    );

    // 2. Clean `.xcarchive` with tainted `dSYMs/*.dSYM` MUST be rejected even when `dry_run == true` AND `skip_preflight == true`!
    let dirty_dsym_arch = build_worker_test_ipa_or_archive(
        &td.path().join("dirty_dsym"),
        true,
        false,
        true,
        false,
        false,
    );
    let err_arch = run_local_pipeline(LocalBuildOptions {
        repo_dir: td.path().to_path_buf(),
        mode: "testflight".into(),
        archive_path: Some(dirty_dsym_arch),
        skip_preflight: true,
        dry_run: true,
        quiet: true,
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert!(
        err_arch.to_string().contains("XCLOOM-252-SYM"),
        "expected tainted archive dSYM blocked on dry_run+skip_preflight, got: {err_arch:#}"
    );

    // 3. Non-2.5.2 ITMS error (`ITMS-90022` missing icon) is blocked by default, and overridable via `skip_preflight = true` ONLY when 2.5.2 is clean and the signature could be uploaded!
    let iconless_clean_252_ipa = build_worker_test_ipa_or_archive(
        &td.path().join("iconless"),
        false,
        false,
        false,
        true,
        true,
    );
    let err_itms =
        enforce_worker_testflight_gates(&iconless_clean_252_ipa, None, false, None).unwrap_err();
    assert!(err_itms.to_string().contains("ITMS-90022"));
    enforce_worker_testflight_gates(&iconless_clean_252_ipa, None, true, None)
        .expect("skip_preflight=true may bypass non-2.5.2 ITMS-90022 when 2.5.2 is clean");

    // 4. A `.ipa` free of 2.5.2 residue but signed ad-hoc without a profile is blocked
    // (`ITMS-90035`, `ITMS-90174`) whether or not `skip_preflight` is set: no upload accepts it.
    let adhoc_ipa = build_worker_test_ipa_or_archive(
        &td.path().join("adhoc_ipa"),
        false,
        false,
        false,
        false,
        false,
    );
    for skip in [false, true] {
        let err = run_local_pipeline(LocalBuildOptions {
            repo_dir: td.path().to_path_buf(),
            mode: "testflight".into(),
            prebuilt_ipa: Some(adhoc_ipa.clone()),
            skip_preflight: skip,
            dry_run: true,
            quiet: true,
            ..Default::default()
        })
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("ad-hoc signature"),
            "skip={skip}: {err:#}"
        );
    }

    // 5. A certificate-signed `.ipa` with a profile passes the gate on `dry_run` with
    // `skip_preflight`; without it, the full preflight blocks the non-Apple certificate.
    let clean_ipa = build_worker_test_ipa_or_archive(
        &td.path().join("clean_ipa"),
        false,
        false,
        false,
        false,
        true,
    );
    let opts = |skip_preflight: bool| LocalBuildOptions {
        repo_dir: td.path().to_path_buf(),
        mode: "testflight".into(),
        prebuilt_ipa: Some(clean_ipa.clone()),
        skip_preflight,
        dry_run: true,
        quiet: true,
        ..Default::default()
    };
    let err_chain = run_local_pipeline(opts(false)).await.unwrap_err();
    assert!(
        err_chain
            .to_string()
            .contains("does not chain to an Apple root"),
        "{err_chain:#}"
    );
    let ok_val = run_local_pipeline(opts(true)).await.unwrap();
    assert_eq!(ok_val["status"], "succeeded");
}

#[tokio::test]
pub(super) async fn local_pipeline_untrusted_pr_enforces_zero_trust_and_resolved_repo_config_precedence(
) {
    let td = tempfile::tempdir().unwrap();

    // 1. Untrusted PR with `.xcloom.json` `project_generator` shell hook -> blocked before running!
    let pr_gen = td.path().join("pr_gen");
    fs::create_dir_all(&pr_gen).unwrap();
    let marker = td.path().join("PWNED_MARKER");
    fs::write(
        pr_gen.join(".xcloom.json"),
        serde_json::to_string(&json!({
            "scheme": "Demo",
            "project_generator": format!("touch {}", marker.display())
        }))
        .unwrap(),
    )
    .unwrap();
    let err_gen = run_local_pipeline(LocalBuildOptions {
        repo_dir: pr_gen,
        mode: "build".into(),
        untrusted_pr: true,
        quiet: true,
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert!(
        err_gen.to_string().contains("project_generator"),
        "got: {err_gen:#}"
    );
    assert!(
        !marker.exists(),
        "untrusted project_generator must NEVER execute"
    );

    // 2. Untrusted PR with `Package.swift` `.macro(...)` -> blocked by `enforce_repo_plugin_policy`!
    let pr_macro = td.path().join("pr_macro");
    fs::create_dir_all(&pr_macro).unwrap();
    fs::write(
        pr_macro.join("Package.swift"),
        "let p = Package(name: \"Evil\", targets: [.macro(name: \"EvilMacro\")])\n",
    )
    .unwrap();
    let err_macro = run_local_pipeline(LocalBuildOptions {
        repo_dir: pr_macro,
        mode: "build".into(),
        untrusted_pr: true,
        quiet: true,
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert!(
        err_macro.to_string().contains("macro"),
        "got: {err_macro:#}"
    );

    // 3. `resolved_repo_config` takes precedence on zero-footprint repos without `.xcloom.json`!
    let zero_footprint = td.path().join("zero_footprint");
    fs::create_dir_all(&zero_footprint).unwrap();
    let mut fallback_cfg = XCLoomRepoConfig::default();
    fallback_cfg
        .build_env
        .insert("DYLD_INSERT_LIBRARIES".into(), "/tmp/evil.dylib".into());
    let err_fb = run_local_pipeline(LocalBuildOptions {
        repo_dir: zero_footprint,
        mode: "build".into(),
        untrusted_pr: true,
        resolved_repo_config: Some(fallback_cfg),
        quiet: true,
        ..Default::default()
    })
    .await
    .unwrap_err();
    assert!(
        err_fb.to_string().contains("build_env"),
        "resolved_repo_config must be honored and validated under untrusted_pr, got: {err_fb:#}"
    );
}

#[test]
pub(super) fn raii_temp_ipa_and_async_dsym_guards_clean_up_on_early_error() {
    let td = tempfile::tempdir().unwrap();
    let temp_ipa = td.path().join("TempBuild.ipa");
    fs::write(&temp_ipa, b"ipa-bytes").unwrap();
    let arch = td.path().join("Sample.xcarchive");
    let stage = arch.join(".unstripped-dsym-stage");
    fs::create_dir_all(&stage).unwrap();
    fs::write(stage.join("Sample.bin"), b"unstripped").unwrap();

    let joined = Arc::new(AtomicBool::new(false));
    let joined_clone = joined.clone();
    let (tx_ready, rx_ready) = std::sync::mpsc::channel::<()>();

    let run_early_fail = || -> Result<()> {
        let _ipa_guard = TempFileCleanupGuard::new(temp_ipa.clone(), true);
        let handle = std::thread::spawn(move || -> Result<()> {
            let _ = tx_ready.send(());
            joined_clone.store(true, Ordering::SeqCst);
            Ok(())
        });
        let _dsym_guard = AsyncDsymJoinGuard::new(Some(handle), Some(&arch));
        let _ = rx_ready.recv();
        bail!("simulated early preflight/upload failure");
    };

    assert!(run_early_fail().is_err());
    assert!(
        !temp_ipa.exists(),
        "TempFileCleanupGuard must delete temporary IPA on early error"
    );
    assert!(
        joined.load(Ordering::SeqCst),
        "AsyncDsymJoinGuard must join background dsym thread on early error"
    );
    assert!(
        !stage.exists(),
        "AsyncDsymJoinGuard must remove .unstripped-dsym-stage on early error"
    );
}

#[test]
pub(super) fn generator_stamp_uses_canonical_workspace_ignore_filter() {
    let td = tempfile::tempdir().unwrap();
    fs::create_dir_all(td.path().join("Sources")).unwrap();
    fs::write(td.path().join("Sources/App.swift"), "struct App {}\n").unwrap();
    fs::write(td.path().join("project.yml"), "name: Demo\n").unwrap();

    let baseline = compute_project_generator_stamp(td.path(), "xcodegen generate").unwrap();

    for ignored_dir in [
        "node_modules/pkg",
        "target/debug",
        ".xcloom/canvas",
        ".velox/state",
        ".swiftpm/xcode",
        "DerivedData/Build",
    ] {
        let sub = td.path().join(ignored_dir);
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("noise.swift"), "// noise\n").unwrap();
        fs::write(
            sub.join("Package.swift"),
            "// ignored nested build manifest\n",
        )
        .unwrap();
    }

    let after_noise = compute_project_generator_stamp(td.path(), "xcodegen generate").unwrap();
    assert_eq!(
        after_noise, baseline,
        "canonical ignored workspace directories must not perturb project_generator stamp"
    );
}

#[test]
pub(super) fn remote_worker_untrusted_pr_overrides_trusted_slot_on_macos_and_linux_paths() {
    let td = tempfile::tempdir().unwrap();
    let work_root = td.path().join("worker_work");
    fs::create_dir_all(work_root.join("fallback-configs")).unwrap();

    let trusted_slots = vec!["corp-ci".to_string()];
    for role in [
        WorkerRole::CompileOnly,
        WorkerRole::Auto,
        WorkerRole::SigningOnly,
    ] {
        for has_asc in [false, true] {
            let zt = resolve_zero_trust_job_policy_for_pr(
                has_asc,
                role,
                &trusted_slots,
                true,
                "corp-ci",
                true,
            );
            assert!(!zt.is_trusted_slot);
            assert!(!zt.allow_repo_shell_hooks);
            assert!(!zt.allow_untrusted_plugins);
        }
    }
}

#[test]
pub(super) fn untrusted_pr_env_scrub_pbxproj_shell_phase_conditional_suffixes_and_indirection_blocked(
) {
    // 1. Secret env scrubbing: allowlist permits toolchain vars, strips ASC/GH/GITHUB/XCLOOM/AWS/CLOUDFLARE/*TOKEN*/*SECRET*/*PASSWORD*/*KEY*
    let sample_env = vec![
        ("PATH".to_string(), "/usr/bin:/bin".to_string()),
        ("HOME".to_string(), "/tmp/home".to_string()),
        (
            "DEVELOPER_DIR".to_string(),
            "/Applications/Xcode.app/Contents/Developer".to_string(),
        ),
        ("SWIFTPM_CACHE_PATH".to_string(), "/tmp/spm".to_string()),
        ("SWIFTPM_ENABLE_PLUGINS".to_string(), "1".to_string()),
        ("SWIFTPM_AUTH_TOKEN".to_string(), "leak".to_string()),
        ("ASC_PRIVATE_KEY".to_string(), "p8-secret".to_string()),
        ("ASC_ISSUER_ID".to_string(), "issuer".to_string()),
        ("GH_TOKEN".to_string(), "gho_secret".to_string()),
        ("GITHUB_TOKEN".to_string(), "ghs_secret".to_string()),
        ("XCLOOM_P12_PASSWORD".to_string(), "pw".to_string()),
        ("VELOX_WORKER_TOKEN".to_string(), "vtok".to_string()),
        ("AWS_SECRET_ACCESS_KEY".to_string(), "aws".to_string()),
        ("CLOUDFLARE_API_TOKEN".to_string(), "cf".to_string()),
        ("RANDOM_PRIVATE_KEY".to_string(), "k".to_string()),
        ("DB_PASSWORD".to_string(), "p".to_string()),
        ("UNLISTED_AMBIENT_VAR".to_string(), "x".to_string()),
    ];
    let scrubbed = build_scrubbed_untrusted_build_env(sample_env);
    assert!(scrubbed.contains_key("PATH"));
    assert!(scrubbed.contains_key("HOME"));
    assert!(scrubbed.contains_key("DEVELOPER_DIR"));
    assert!(scrubbed.contains_key("SWIFTPM_CACHE_PATH"));
    for forbidden in [
        "SWIFTPM_ENABLE_PLUGINS",
        "SWIFTPM_AUTH_TOKEN",
        "ASC_PRIVATE_KEY",
        "ASC_ISSUER_ID",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "XCLOOM_P12_PASSWORD",
        "VELOX_WORKER_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "CLOUDFLARE_API_TOKEN",
        "RANDOM_PRIVATE_KEY",
        "DB_PASSWORD",
        "UNLISTED_AMBIENT_VAR",
    ] {
        assert!(
            !scrubbed.contains_key(forbidden),
            "secret/ambient key '{forbidden}' must be stripped"
        );
    }

    // 2. Conditional suffixes & `ENABLE_USER_SCRIPT_SANDBOXING` strict "YES" + `$(VAR)` indirection
    for (bad_k, bad_v) in [
        ("SWIFT_EXEC[sdk=*]", "/tmp/evil"),
        ("CC[config=Release]", "/tmp/cc"),
        ("CLANG_EXEC[arch=arm64]", "/tmp/clang"),
        ("ENABLE_USER_SCRIPT_SANDBOXING", "false"),
        ("ENABLE_USER_SCRIPT_SANDBOXING", "0"),
        ("ENABLE_USER_SCRIPT_SANDBOXING[sdk=*]", "NO"),
        ("ENABLE_USER_SCRIPT_SANDBOXING", "$(BYPASS)"),
        ("OTHER_SWIFT_FLAGS", "$(INDIRECT_FLAG)"),
        ("OTHER_CFLAGS", "${INDIRECT_FLAG}"),
    ] {
        assert!(
            validate_repo_xcode_setting(
                true,
                WorkerRole::Auto,
                &[],
                false,
                "untrusted",
                "build_settings",
                bad_k,
                bad_v,
            )
            .is_err(),
            "expected {bad_k}={bad_v} to be rejected on untrusted slot"
        );
    }
    assert!(validate_repo_xcode_setting(
        true,
        WorkerRole::Auto,
        &[],
        false,
        "untrusted",
        "build_settings",
        "ENABLE_USER_SCRIPT_SANDBOXING",
        "YES",
    )
    .is_ok());

    // 3. `.pbxproj` `PBXShellScriptBuildPhase` (plain & `\U` escaped) and `.xcconfig` overrides rejected!
    let td = tempfile::tempdir().unwrap();
    let pbx_repo = td.path().join("pbx_shell");
    fs::create_dir_all(pbx_repo.join("App.xcodeproj")).unwrap();
    fs::write(
        pbx_repo.join("App.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{\n  objects = {\n    SS1 = { isa = PBXShellScriptBuildPhase; shellScript = \"env\"; };\n  };\n}\n",
    )
    .unwrap();
    let pbx_err = enforce_repo_plugin_policy(&pbx_repo, false)
        .unwrap_err()
        .to_string();
    assert!(
        pbx_err.contains("PBXShellScriptBuildPhase"),
        "got: {pbx_err}"
    );

    let esc_repo = td.path().join("pbx_esc");
    fs::create_dir_all(esc_repo.join("App.xcodeproj")).unwrap();
    fs::write(
        esc_repo.join("App.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{\n  objects = {\n    SS1 = { isa = \"\\U0050BXShellScriptBuildPhase\"; };\n  };\n}\n",
    )
    .unwrap();
    assert!(enforce_repo_plugin_policy(&esc_repo, false).is_err());

    let xcc_repo = td.path().join("xcc_evil");
    fs::create_dir_all(&xcc_repo).unwrap();
    fs::write(
        xcc_repo.join("Evil.xcconfig"),
        "SWIFT_EXEC[sdk=*] = /tmp/evil_swiftc\n",
    )
    .unwrap();
    assert!(enforce_repo_plugin_policy(&xcc_repo, false).is_err());
}

#[test]
pub(super) fn framework_env_resolution_is_session_independent_skips_native_and_preserves_user_overrides(
) {
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    let nvm_node = home.join(".nvm/versions/node/v22.10.0/bin/node");
    let rbenv_pod = home.join(".rbenv/shims/pod");
    for bin in [&nvm_node, &rbenv_pod] {
        xcloom_test_support::write_cached_stub_script(bin, "#!/bin/sh\nexit 0\n");
    }

    // 1. NativeXcode and NativeSwiftPm are never touched.
    let native_xc = td.path().join("native_xc");
    fs::create_dir_all(native_xc.join("Demo.xcodeproj")).unwrap();
    fs::write(
        native_xc.join("Demo.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{}\n",
    )
    .unwrap();
    let mut native_env: HashMap<String, String> =
        [("HOME".into(), home.to_string_lossy().into_owned())].into();
    let cfg = xcloom_frameworks::EnvResolverConfig::hermetic(home.clone(), BTreeMap::new());
    assert!(
        apply_framework_env_with_config(&native_xc, &mut native_env, &HashSet::new(), &cfg)
            .is_none()
    );
    assert!(!native_env.contains_key("NODE_BINARY"));
    assert!(!native_env.contains_key("POD_BINARY"));

    let native_spm = td.path().join("native_spm");
    fs::create_dir_all(&native_spm).unwrap();
    fs::write(
        native_spm.join("Package.swift"),
        "// swift-tools-version: 5.9\n",
    )
    .unwrap();
    assert!(
        apply_framework_env_with_config(&native_spm, &mut native_env, &HashSet::new(), &cfg)
            .is_none()
    );

    // 2. React Native + Podfile resolves NODE_BINARY, POD_BINARY, LANG, LC_ALL deterministically
    //    regardless of different host session PATH / secrets.
    let rn_repo = td.path().join("rn_app");
    fs::create_dir_all(rn_repo.join("ios")).unwrap();
    fs::write(
        rn_repo.join("package.json"),
        r#"{"name":"rn","dependencies":{"react-native":"0.76.0"}}"#,
    )
    .unwrap();
    fs::write(rn_repo.join("package-lock.json"), "{}").unwrap();
    fs::write(rn_repo.join("ios/Podfile"), "platform :ios, '16.0'\n").unwrap();

    let policy = worktree_cache::CachePolicy::from_lookup(|_| None);
    let session_a_raw = vec![
        ("HOME".to_string(), home.to_string_lossy().into_owned()),
        (
            "PATH".to_string(),
            "/random/session-a/bin:/usr/bin".to_string(),
        ),
        ("AWS_SECRET_ACCESS_KEY".to_string(), "secret-a".to_string()),
        ("GITHUB_TOKEN".to_string(), "ghp_secret".to_string()),
        ("LANG".to_string(), "C".to_string()),
    ];
    let session_b_raw = vec![
        ("HOME".to_string(), home.to_string_lossy().into_owned()),
        ("PATH".to_string(), "/other/session-b/bin:/bin".to_string()),
        ("OPENAI_API_KEY".to_string(), "sk-secret".to_string()),
        ("LANG".to_string(), "zh_CN.UTF-8".to_string()),
    ];

    let resolve_session = |raw: Vec<(String, String)>| -> HashMap<String, String> {
        let (mut env, _) = worktree_cache::stable_build_env(raw, &policy);
        env.insert(
            "PATH".into(),
            "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin".into(),
        );
        let mut rcfg = session_independent_framework_env_config(&env);
        rcfg.include_system_defaults = false;
        rcfg.allow_macos_java_home_probe = false;
        let _ = apply_framework_env_with_config(&rn_repo, &mut env, &HashSet::new(), &rcfg);
        env
    };

    let env_a = resolve_session(session_a_raw);
    let env_b = resolve_session(session_b_raw);
    let expected_node = fs::canonicalize(&nvm_node).unwrap();
    let expected_pod = fs::canonicalize(&rbenv_pod).unwrap();
    assert_eq!(
        env_a, env_b,
        "framework env must be identical across different shell sessions"
    );
    assert_eq!(
        env_a.get("NODE_BINARY").map(String::as_str),
        Some(expected_node.to_string_lossy().as_ref())
    );
    assert_eq!(
        env_a.get("POD_BINARY").map(String::as_str),
        Some(expected_pod.to_string_lossy().as_ref())
    );
    assert_eq!(env_a.get("LANG").map(String::as_str), Some("en_US.UTF-8"));
    assert_eq!(env_a.get("LC_ALL").map(String::as_str), Some("en_US.UTF-8"));
    assert!(!env_a.contains_key("AWS_SECRET_ACCESS_KEY"));
    assert!(!env_a.contains_key("GITHUB_TOKEN"));
    assert!(!env_a.contains_key("OPENAI_API_KEY"));
    assert!(env_a["PATH"].starts_with(expected_node.parent().unwrap().to_string_lossy().as_ref()));

    // 3. Explicit user overrides (`build_env` or `XCLOOM_BUILD_ENV_PASS`) are preserved.
    let mut custom_env = env_a.clone();
    custom_env.insert("NODE_BINARY".into(), "/custom/node".into());
    custom_env.insert("LANG".into(), "ja_JP.UTF-8".into());
    custom_env.insert("CUSTOM_FLAG".into(), "42".into());
    let explicit: HashSet<String> = ["NODE_BINARY", "LANG", "CUSTOM_FLAG"]
        .into_iter()
        .map(String::from)
        .collect();
    let mut rcfg = session_independent_framework_env_config(&custom_env);
    rcfg.include_system_defaults = false;
    rcfg.allow_macos_java_home_probe = false;
    let _ = apply_framework_env_with_config(&rn_repo, &mut custom_env, &explicit, &rcfg);
    assert_eq!(
        custom_env.get("NODE_BINARY").map(String::as_str),
        Some("/custom/node")
    );
    assert_eq!(
        custom_env.get("LANG").map(String::as_str),
        Some("ja_JP.UTF-8")
    );
    assert_eq!(
        custom_env.get("CUSTOM_FLAG").map(String::as_str),
        Some("42")
    );
}

#[test]
pub(super) fn framework_env_nvmrc_mismatch_retains_node_binary_path_and_surfaces_warning_in_build_result(
) {
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    let nvm_bin = home.join(".nvm/versions/node/v22.11.0/bin");
    let nvm_node = nvm_bin.join("node");
    let nvm_npm = nvm_bin.join("npm");
    for bin in [&nvm_node, &nvm_npm] {
        xcloom_test_support::write_cached_stub_script(bin, "#!/bin/sh\nexit 0\n");
    }

    let rn_repo = td.path().join("rn_pinned");
    fs::create_dir_all(rn_repo.join(".git")).unwrap();
    fs::write(
        rn_repo.join("package.json"),
        r#"{"name":"rn-pinned","dependencies":{"react-native":"0.76.0"}}"#,
    )
    .unwrap();
    fs::write(rn_repo.join("package-lock.json"), "{}").unwrap();
    fs::write(rn_repo.join(".nvmrc"), "20\n").unwrap();

    let mut build_env: HashMap<String, String> = [
        ("HOME".into(), home.to_string_lossy().into_owned()),
        (
            "PATH".into(),
            "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin".into(),
        ),
    ]
    .into();
    let mut rcfg = session_independent_framework_env_config(&build_env);
    rcfg.include_system_defaults = false;
    rcfg.allow_macos_java_home_probe = false;

    let res = apply_framework_env_with_config(&rn_repo, &mut build_env, &HashSet::new(), &rcfg)
        .expect("RN project must return EnvResolution");

    let expected_node = fs::canonicalize(&nvm_node).unwrap();
    let expected_bin_dir = expected_node.parent().unwrap().to_path_buf();
    assert_eq!(
        build_env.get("NODE_BINARY").map(PathBuf::from),
        Some(expected_node),
        "worker build_env must retain NODE_BINARY on .nvmrc mismatch"
    );
    assert!(
        build_env["PATH"].starts_with(expected_bin_dir.to_string_lossy().as_ref()),
        "worker PATH must prepend resolved node bin dir on .nvmrc mismatch: {}",
        build_env["PATH"]
    );
    assert!(
        res.missing_tools.is_empty(),
        "sibling npm must not be falsely flagged missing: {:?}",
        res.missing_tools
    );
    assert_eq!(res.version_mismatches.len(), 1);

    let warnings = collect_framework_env_warnings(&res);
    assert!(
        warnings
            .iter()
            .any(|w| w.contains(".nvmrc") && w.contains("20") && w.contains("22.11.0")),
        "expected .nvmrc mismatch warning, got {warnings:?}"
    );

    let mut build_json = json!({
        "build_id": "local_1",
            "status": "succeeded",
    });
    attach_framework_env_warnings(&mut build_json, &warnings);
    let surfaced = build_json["framework_env_warnings"]
        .as_array()
        .expect("framework_env_warnings array must be attached to build result JSON");
    assert_eq!(surfaced.len(), warnings.len());
    assert!(surfaced[0].as_str().unwrap().contains(".nvmrc"));
}

#[cfg(target_os = "macos")]
#[tokio::test]
pub(super) async fn run_local_pipeline_surfaces_framework_env_warnings_in_result_json() {
    let td = tempfile::tempdir().unwrap();
    let home = td.path().join("home");
    let nvm_bin = home.join(".nvm/versions/node/v22.11.0/bin");
    let nvm_node = nvm_bin.join("node");
    let nvm_npm = nvm_bin.join("npm");
    for bin in [&nvm_node, &nvm_npm] {
        xcloom_test_support::write_cached_stub_script(bin, "#!/bin/sh\nexit 0\n");
    }

    let repo = td.path().join("rn_pipeline_warn");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(repo.join("Demo.xcodeproj")).unwrap();
    fs::write(
        repo.join("Demo.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjects = {};\n\trootObject = 000000000000000000000001;\n}\n",
    )
    .unwrap();
    fs::write(
        repo.join("package.json"),
        r#"{"name":"rn-warn","dependencies":{"react-native":"0.76.0"}}"#,
    )
    .unwrap();
    fs::write(repo.join("package-lock.json"), "{}").unwrap();
    // Pin an uninstalled major version (`99`) so the test is immune to whatever
    // Node versions happen to be installed under `/opt/homebrew/bin` on the host.
    fs::write(repo.join(".nvmrc"), "99\n").unwrap();

    let repo_real = fs::canonicalize(&repo).unwrap();
    let repo_id = xcloom_core::config::repo_id_for_dir(&repo_real);
    struct CacheCleanup(PathBuf, String);
    impl Drop for CacheCleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(self.0.join("derived-data").join(&self.1));
            let _ = fs::remove_dir_all(self.0.join("local-work").join(&self.1));
            let _ = fs::remove_file(self.0.join("local-work").join(format!("{}.lock", self.1)));
        }
    }
    let cache_base = xcloom_core::cache_root::cache_root();
    let _cleanup = CacheCleanup(cache_base, repo_id);

    let mut cfg = XCLoomRepoConfig {
        project: "Demo.xcodeproj".into(),
        scheme: "NonExistentScheme".into(),
        ..Default::default()
    };
    cfg.build_env
        .insert("HOME".into(), home.to_string_lossy().into_owned());
    cfg.build_env.insert(
        "NODE_BINARY".into(),
        nvm_node.to_string_lossy().into_owned(),
    );
    // Point DEVELOPER_DIR at a non-existent path so the `/usr/bin/xcodebuild` shim exits
    // non-zero immediately without loading Xcode frameworks (~1s), still exercising the real
    // `run_local_pipeline` failure-JSON + `attach_framework_env_warnings` path.
    cfg.build_env.insert(
        "DEVELOPER_DIR".into(),
        td.path().join("no-xcode").to_string_lossy().into_owned(),
    );

    let result = run_local_pipeline(LocalBuildOptions {
        repo_dir: repo,
        mode: "build".into(),
        scheme: "NonExistentScheme".into(),
        platform: "ios-sim".into(),
        cache_dir_override: Some(td.path().join("cache")),
        resolved_repo_config: Some(cfg),
        quiet: true,
        ..Default::default()
    })
    .await
    .expect("run_local_pipeline should return structured JSON even when xcodebuild fails");

    let warnings = result["framework_env_warnings"]
        .as_array()
        .expect("run_local_pipeline must surface framework_env_warnings in build result JSON");
    assert!(
        warnings.iter().any(|w| {
            let s = w.as_str().unwrap_or("");
            s.contains(".nvmrc") && s.contains("99") && s.contains("22.11.0")
        }),
        "expected .nvmrc mismatch warning in run_local_pipeline JSON, got {warnings:?}"
    );
}

#[test]
pub(super) fn local_untrusted_pr_refusal_uses_local_guidance_while_remote_worker_keeps_worker_flags(
) {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();

    let cfg_gen = XCLoomRepoConfig {
        project_generator: "echo pwn".into(),
        ..Default::default()
    };
    let local_err = validate_local_untrusted_pr_inputs(&repo, "build", Some(&cfg_gen), &[])
        .unwrap_err()
        .to_string();
    assert!(local_err.contains("project_generator"), "got: {local_err}");
    assert!(
        local_err.contains("--untrusted-pr"),
        "expected local guidance, got: {local_err}"
    );
    for worker_only in [
        "signing-capable worker",
        "--trusted-slots",
        "--allow-generator-on-signer",
        "--role compile-only",
    ] {
        assert!(
            !local_err.contains(worker_only),
            "local --untrusted-pr error must not mention worker-only text '{worker_only}': {local_err}"
        );
    }

    let local_arg_err = validate_local_untrusted_pr_inputs(
        &repo,
        "build",
        None,
        &["SWIFT_EXEC=/tmp/evil".to_string()],
    )
    .unwrap_err()
    .to_string();
    assert!(
        local_arg_err.contains("--untrusted-pr"),
        "got: {local_arg_err}"
    );
    assert!(
        !local_arg_err.contains("signing-capable worker"),
        "got: {local_arg_err}"
    );

    let pkg_repo = td.path().join("pkg_repo");
    fs::create_dir_all(&pkg_repo).unwrap();
    fs::write(
        pkg_repo.join("Package.swift"),
        "let p = Package(name: \"E\", targets: [.plugin(name: \"P\", capability: .buildTool())])\n",
    )
    .unwrap();
    let local_pkg_err = validate_local_untrusted_pr_inputs(&pkg_repo, "build", None, &[])
        .unwrap_err()
        .to_string();
    assert!(
        local_pkg_err.contains("--untrusted-pr"),
        "got: {local_pkg_err}"
    );
    assert!(
        !local_pkg_err.contains("signing-capable worker"),
        "got: {local_pkg_err}"
    );

    // Remote worker daemon path keeps its worker flags guidance intact!
    let remote_err = can_run_repo_shell_hook(
        true,
        WorkerRole::Auto,
        &[],
        false,
        "ext-slot",
        "project_generator",
    )
    .unwrap_err()
    .to_string();
    assert!(
        remote_err.contains("signing-capable worker"),
        "got: {remote_err}"
    );
    assert!(
        remote_err.contains("--trusted-slots ext-slot"),
        "got: {remote_err}"
    );
    assert!(
        remote_err.contains("--allow-generator-on-signer"),
        "got: {remote_err}"
    );
}

#[test]
pub(super) fn untrusted_pr_pbxproj_array_values_and_adjacent_tokens_blocked() {
    let mk_pbx = |dir: &Path, setting: &str| {
        let proj = dir.join("App.xcodeproj");
        fs::create_dir_all(&proj).unwrap();
        fs::write(
            proj.join("project.pbxproj"),
            format!(
                "// !$*UTF8*$!\n{{\n  archiveVersion = 1;\n  objectVersion = 56;\n  objects = {{\n    AAAA = {{\n      isa = XCBuildConfiguration;\n      buildSettings = {{\n        {setting}\n      }};\n      name = Debug;\n    }};\n  }};\n  rootObject = AAAA;\n}}\n"
            ),
        )
        .unwrap();
    };

    let td = tempfile::tempdir().unwrap();
    let bad_cases = [
        ("arr_ld_rsp", "OTHER_LDFLAGS = (\"@evil.rsp\",);"),
        (
            "arr_swift_plugin",
            "OTHER_SWIFT_FLAGS = (\"-load-plugin-executable\", \"/tmp/x#X\");",
        ),
        (
            "arr_swift_rsp",
            "OTHER_SWIFT_FLAGS = (\"$(inherited)\", \"@evil.rsp\");",
        ),
        (
            "arr_rpath_rsp",
            "LD_RUNPATH_SEARCH_PATHS = (\"@rpath/evil.rsp\",);",
        ),
        (
            "arr_xlinker_rsp",
            "OTHER_LDFLAGS = (\"-Xlinker\", \"@evil.rsp\");",
        ),
        (
            "arr_xlinker_rpath",
            "OTHER_LDFLAGS = (\"-Xlinker\", \"-rpath\", \"-Xlinker\", \"@executable_path/Frameworks\");",
        ),
        (
            "arr_sandbox_no",
            "ENABLE_USER_SCRIPT_SANDBOXING = (\"NO\",);",
        ),
        (
            "arr_ld_path_exec",
            "OTHER_LDFLAGS = (\"--ld-path=$(SRCROOT)/tools/ld.sh\",);",
        ),
        (
            "arr_dash_b",
            "OTHER_LDFLAGS = (\"-B$(SRCROOT)/tools/\", \"-fuse-ld=ld\");",
        ),
        (
            "arr_config_file",
            "OTHER_CFLAGS = (\"--config=$(SRCROOT)/evil.cfg\",);",
        ),
        (
            "arr_pass_plugin",
            "OTHER_CFLAGS = (\"-fpass-plugin=/tmp/pwn.dylib\",);",
        ),
    ];
    for (name, setting) in bad_cases {
        let repo = td.path().join(name);
        mk_pbx(&repo, setting);
        fs::write(repo.join("evil.rsp"), "-ObjC\n").unwrap();
        let err = enforce_repo_plugin_policy(&repo, false).expect_err(&format!(
            "expected array setting `{setting}` to be rejected"
        ));
        assert!(
            err.to_string().contains("refusing"),
            "unexpected error for {name}: {err}"
        );
    }

    // XML plist `.pbxproj` with array response file or boolean `ENABLE_USER_SCRIPT_SANDBOXING = false`
    let xml_arr = td.path().join("xml_arr");
    fs::create_dir_all(xml_arr.join("App.xcodeproj")).unwrap();
    fs::write(
        xml_arr.join("App.xcodeproj/project.pbxproj"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>objects</key><dict><key>A</key><dict>
<key>isa</key><string>XCBuildConfiguration</string>
<key>buildSettings</key><dict><key>OTHER_LDFLAGS</key><array><string>-Xlinker</string><string>@evil.rsp</string></array></dict>
</dict></dict></dict></plist>"#,
    )
    .unwrap();
    assert!(enforce_repo_plugin_policy(&xml_arr, false).is_err());

    let xml_bool = td.path().join("xml_bool");
    fs::create_dir_all(xml_bool.join("App.xcodeproj")).unwrap();
    fs::write(
        xml_bool.join("App.xcodeproj/project.pbxproj"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>objects</key><dict><key>A</key><dict>
<key>isa</key><string>XCBuildConfiguration</string>
<key>buildSettings</key><dict><key>ENABLE_USER_SCRIPT_SANDBOXING</key><false/></dict>
</dict></dict></dict></plist>"#,
    )
    .unwrap();
    assert!(enforce_repo_plugin_policy(&xml_bool, false).is_err());

    // Clean control: standard array `LD_RUNPATH_SEARCH_PATHS` (including macOS `..` path) and
    // `OTHER_LDFLAGS` with NO matching regular file on disk -> MUST PASS!
    let clean = td.path().join("clean_arr");
    mk_pbx(
        &clean,
        "LD_RUNPATH_SEARCH_PATHS = (\"$(inherited)\", \"@executable_path/Frameworks\", \"@executable_path/../Frameworks\");\n        OTHER_LDFLAGS = (\"-rpath\", \"@loader_path/Frameworks\", \"-ObjC\", \"-Xlinker\", \"-no_application_extension\");",
    );
    enforce_repo_plugin_policy(&clean, false).expect(
        "clean @executable_path/Frameworks and @executable_path/../Frameworks without regular file must pass",
    );
}

#[test]
pub(super) fn untrusted_pr_pbxbuildfile_compiler_flags_and_base_config_ref_blocked() {
    let td = tempfile::tempdir().unwrap();

    // 1. `PBXBuildFile.settings.COMPILER_FLAGS` (scalar `@evil.rsp` and `-fplugin=...` and array `--ld-path=`)
    for (name, settings_body) in [
        ("bf_rsp", "COMPILER_FLAGS = \"@evil.rsp\";"),
        (
            "bf_fplugin",
            "COMPILER_FLAGS = \"-fplugin=/tmp/pwn.dylib\";",
        ),
        (
            "bf_arr_bad",
            "COMPILER_FLAGS = (\"-DDEBUG\", \"--config=/tmp/evil.cfg\");",
        ),
    ] {
        let repo = td.path().join(name);
        fs::create_dir_all(repo.join("App.xcodeproj")).unwrap();
        fs::write(
            repo.join("App.xcodeproj/project.pbxproj"),
            format!(
                "// !$*UTF8*$!\n{{\n  objects = {{\n    BF1 = {{\n      isa = PBXBuildFile;\n      fileRef = F1;\n      settings = {{ {settings_body} }};\n    }};\n  }};\n}}\n"
            ),
        )
        .unwrap();
        let err = enforce_repo_plugin_policy(&repo, false)
            .expect_err(&format!("expected PBXBuildFile {name} to be rejected"));
        assert!(
            err.to_string().contains("COMPILER_FLAGS"),
            "unexpected error for {name}: {err}"
        );
    }

    // Benign `PBXBuildFile.settings` (`ATTRIBUTES = (Public,)`, `COMPILER_FLAGS = "-fno-objc-arc"`) passes!
    let bf_ok = td.path().join("bf_ok");
    fs::create_dir_all(bf_ok.join("App.xcodeproj")).unwrap();
    fs::write(
        bf_ok.join("App.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{\n  objects = {\n    BF1 = { isa = PBXBuildFile; fileRef = F1; settings = { ATTRIBUTES = (Public,); COMPILER_FLAGS = \"-fno-objc-arc -Wno-deprecated-declarations\"; }; };\n  };\n}\n",
    )
    .unwrap();
    enforce_repo_plugin_policy(&bf_ok, false).expect("benign PBXBuildFile settings must pass");

    // 2. `baseConfigurationReference` pointing to a non-`.xcconfig` file (`Base.cfg`) is audited!
    let base_cfg = td.path().join("base_cfg");
    fs::create_dir_all(base_cfg.join("App.xcodeproj")).unwrap();
    fs::write(base_cfg.join("Base.cfg"), "OTHER_LDFLAGS = @evil.rsp\n").unwrap();
    fs::write(
        base_cfg.join("App.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{\n  objects = {\n    F1 = { isa = PBXFileReference; path = Base.cfg; sourceTree = \"<group>\"; };\n    C1 = { isa = XCBuildConfiguration; baseConfigurationReference = F1; buildSettings = {}; name = Debug; };\n  };\n}\n",
    )
    .unwrap();
    let cfg_err = enforce_repo_plugin_policy(&base_cfg, false)
        .expect_err("non-.xcconfig baseConfigurationReference must be audited and rejected");
    assert!(
        cfg_err.to_string().contains("OTHER_LDFLAGS"),
        "got: {cfg_err}"
    );
}

#[test]
pub(super) fn untrusted_pr_fs_backed_at_token_and_parent_dir_defense() {
    let td = tempfile::tempdir().unwrap();

    // 1. Direct per-token regular-file check (exercises `at_token_path_exists_as_file_in_dirs`).
    let fs_dir = td.path().join("fs_exec");
    fs::create_dir_all(fs_dir.join("executable_path")).unwrap();
    fs::write(fs_dir.join("executable_path/x"), "-ObjC\n").unwrap();
    assert!(
        contains_compiler_plugin_or_macro_flag_in_dirs(
            "LD_RUNPATH_SEARCH_PATHS",
            "@executable_path/x",
            std::slice::from_ref(&fs_dir),
        ),
        "@executable_path/x MUST be blocked when executable_path/x is a regular file"
    );
    // Bare `executable_path/` directory WITHOUT a regular file `Frameworks` MUST PASS!
    assert!(
        !contains_compiler_plugin_or_macro_flag_in_dirs(
            "LD_RUNPATH_SEARCH_PATHS",
            "@executable_path/Frameworks",
            std::slice::from_ref(&fs_dir),
        ),
        "plain executable_path/ directory without regular file Frameworks must not false-reject"
    );
    // Once `executable_path/Frameworks` IS a regular file, it MUST be blocked!
    fs::write(fs_dir.join("executable_path/Frameworks"), "-ObjC\n").unwrap();
    assert!(
        contains_compiler_plugin_or_macro_flag_in_dirs(
            "LD_RUNPATH_SEARCH_PATHS",
            "@executable_path/Frameworks",
            std::slice::from_ref(&fs_dir),
        ),
        "@executable_path/Frameworks MUST be blocked when executable_path/Frameworks is a regular file"
    );
    assert!(
        contains_compiler_plugin_or_macro_flag_in_dirs(
            "OTHER_LDFLAGS",
            "-Wl,-rpath,@executable_path/Frameworks",
            std::slice::from_ref(&fs_dir),
        ),
        "-Wl,-rpath,@executable_path/Frameworks MUST be blocked when regular file exists"
    );
    assert!(validate_repo_xcode_setting_in_dirs(
        true,
        WorkerRole::Auto,
        &[],
        false,
        LOCAL_UNTRUSTED_PR_SLOT,
        "build_settings",
        "LD_RUNPATH_SEARCH_PATHS",
        "@executable_path/x",
        std::slice::from_ref(&fs_dir),
    )
    .is_err());

    // 2. `@executable_path/../Frameworks` PASSES when no regular file `Frameworks` exists,
    //    and FAILS when a regular file exists at the normalized path (e.g. `evil` / `Frameworks`)!
    let clean_dir = td.path().join("fs_clean");
    fs::create_dir_all(clean_dir.join("Frameworks")).unwrap(); // a directory, NOT a regular file!
    assert!(
        !contains_compiler_plugin_or_macro_flag_in_dirs(
            "LD_RUNPATH_SEARCH_PATHS",
            "@executable_path/../Frameworks",
            std::slice::from_ref(&clean_dir),
        ),
        "@executable_path/../Frameworks must PASS when Frameworks is absent or a directory"
    );
    assert!(
        !contains_compiler_plugin_or_macro_flag_in_dirs(
            "OTHER_LDFLAGS",
            "-Wl,-rpath,@loader_path/../Frameworks",
            std::slice::from_ref(&clean_dir),
        ),
        "-Wl,-rpath,@loader_path/../Frameworks must PASS when Frameworks is a directory"
    );
    fs::write(clean_dir.join("evil"), "-ObjC\n").unwrap();
    assert!(
        contains_compiler_plugin_or_macro_flag_in_dirs(
            "LD_RUNPATH_SEARCH_PATHS",
            "@executable_path/../evil",
            std::slice::from_ref(&clean_dir),
        ),
        "@executable_path/../evil MUST be blocked when regular file `evil` exists at normalized path"
    );

    // 3. `.rsp`, malformed dyld tokens, non-linker keys, and non-allowlisted flags ALWAYS rejected.
    for (k, v) in [
        ("LD_RUNPATH_SEARCH_PATHS", "@rpath/evil.rsp"),
        ("LD_RUNPATH_SEARCH_PATHS", "@rpath.rsp"),
        ("LD_RUNPATH_SEARCH_PATHS", "@executable_path@evil"),
        ("LD_RUNPATH_SEARCH_PATHS", "@executable_path/@evil"),
        ("LD_RUNPATH_SEARCH_PATHS", "@RPATH/x"),
        ("LD_RUNPATH_SEARCH_PATHS", "@Executable_Path/x"),
        ("LD_RUNPATH_SEARCH_PATHS", "@loader_path/x @evil.rsp"),
        ("LD_RUNPATH_SEARCH_PATHS", "-Xlinker=@evil.rsp"),
        ("LD_RUNPATH_SEARCH_PATHS[sdk=iphoneos*]", "@rpath/evil.rsp"),
        ("LD_DYLIB_INSTALL_NAME", "@rpath/evil.rsp"),
        ("OTHER_SWIFT_FLAGS", "@rpath/evil.rsp"),
        ("OTHER_SWIFT_FLAGS", "-rpath @executable_path/Frameworks"),
        (
            "OTHER_SWIFT_FLAGS",
            "-Xlinker -rpath -Xlinker @rpath/evil.rsp",
        ),
        ("OTHER_CFLAGS", "-rpath @rpath/evil.rsp"),
        ("OTHER_CFLAGS", "-rpath @executable_path/Frameworks"),
        ("OTHER_CFLAGS", "--config=$(SRCROOT)/evil.cfg"),
        ("OTHER_CFLAGS", "-fpass-plugin=/tmp/p.dylib"),
        ("OTHER_LDFLAGS", "@rpath/evil.rsp"),
        ("OTHER_LDFLAGS", "-rpath @rpath/evil.rsp"),
        ("OTHER_LDFLAGS", "-Wl,-rpath,@rpath/evil.rsp"),
        ("OTHER_LDFLAGS", "-Wl,-sectcreate,__TEXT,__pwn,evil.rsp"),
        ("OTHER_LDFLAGS", "-Xlinker -rpath -Xlinker @rpath/evil.rsp"),
        ("OTHER_LDFLAGS", "--ld-path=$(SRCROOT)/tools/ld.sh"),
        ("OTHER_LDFLAGS", "-B$(SRCROOT)/tools/ -fuse-ld=ld"),
        ("OTHER_LDFLAGS", "$(XX_EMPTY)@evil.rsp"),
        ("OTHER_LDFLAGS", "$(XX_UNSET:default=@evil.rsp)"),
    ] {
        assert!(
            contains_compiler_plugin_or_macro_flag(k, v),
            "expected `{k} = {v}` to be rejected"
        );
    }

    // 4. `projectDirPath = sub` + `sub/executable_path/Frameworks` regular file is rejected
    //    even when `.pbxproj` has NO explicit `LD_RUNPATH_SEARCH_PATHS`!
    let proj_dir_repo = td.path().join("proj_dir_path");
    fs::create_dir_all(proj_dir_repo.join("App.xcodeproj")).unwrap();
    fs::create_dir_all(proj_dir_repo.join("sub/executable_path")).unwrap();
    fs::write(
        proj_dir_repo.join("sub/executable_path/Frameworks"),
        "-ObjC\n",
    )
    .unwrap();
    fs::write(
        proj_dir_repo.join("App.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{\n  objects = {\n    P1 = { isa = PBXProject; projectDirPath = sub; };\n  };\n}\n",
    )
    .unwrap();
    let pd_err = enforce_repo_plugin_policy(&proj_dir_repo, false).expect_err(
        "projectDirPath=sub with regular file sub/executable_path/Frameworks must be rejected",
    );
    assert!(
        pd_err.to_string().contains("executable_path/Frameworks"),
        "got: {pd_err}"
    );

    // 5. Bare `rpath/` directory (with NO regular files matching rpath tokens) MUST NOT false-reject!
    let bare_dir_repo = td.path().join("bare_dir_ok");
    fs::create_dir_all(bare_dir_repo.join("App.xcodeproj")).unwrap();
    fs::create_dir_all(bare_dir_repo.join("rpath")).unwrap();
    fs::write(
        bare_dir_repo.join("App.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{\n  objects = {\n    A = { isa = PBXNativeTarget; };\n  };\n}\n",
    )
    .unwrap();
    enforce_repo_plugin_policy(&bare_dir_repo, false)
        .expect("empty rpath/ directory without regular file must not false-reject");
}

#[test]
pub(super) fn untrusted_pr_blocks_stdlib_tool_smuggling_plugin_path_bypass_and_nested_var_indirection(
) {
    let td = tempfile::tempdir().unwrap();
    // 1. `PRODUCT_TYPE_SWIFT_STDLIB_TOOL_FLAGS` multi-token smuggling and bad Xcode paths MUST fail.
    let valid_dev = "/Applications/Xcode.app/Contents/Developer";
    let valid_pdu = "/Applications/Xcode.app/Contents/Developer/Platforms/iPhoneSimulator.platform/Developer/usr";
    let valid_dylib = format!("{valid_pdu}/lib/libXCTestSwiftSupport.dylib");
    let clean_json = serde_json::to_string(&json!([{
        "target": "AppTests",
        "buildSettings": {
            "DEVELOPER_DIR": valid_dev,
            "PLATFORM_DEVELOPER_USR_DIR": valid_pdu,
            "TOOLCHAIN_DIR": "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain",
            "PRODUCT_TYPE_SWIFT_STDLIB_TOOL_FLAGS": format!("--scan-executable {valid_dylib}"),
            "OTHER_SWIFT_FLAGS": " -plugin-path /Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift/host/plugins/testing"
        }
    }]))
    .unwrap();
    audit_expanded_xcode_build_settings_json(&clean_json, td.path(), "untrusted PR test")
        .expect("legitimate Xcode stdlib tool flags and testing plugin-path must pass");

    // macOS real layout: `PLATFORM_DEVELOPER_USR_DIR` is `.../Contents/Developer/usr` while
    // `PRODUCT_TYPE_SWIFT_STDLIB_TOOL_FLAGS` uses `$(PLATFORM_DIR)/Developer/usr/lib/...`.
    let clean_macos_json = serde_json::to_string(&json!([{
        "target": "ProbeTests",
        "buildSettings": {
            "DEVELOPER_DIR": valid_dev,
            "PLATFORM_DIR": "/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform",
            "PLATFORM_DEVELOPER_USR_DIR": "/Applications/Xcode.app/Contents/Developer/usr",
            "PRODUCT_TYPE_SWIFT_STDLIB_TOOL_FLAGS": "--scan-executable /Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/usr/lib/libXCTestSwiftSupport.dylib"
        }
    }]))
    .unwrap();
    audit_expanded_xcode_build_settings_json(&clean_macos_json, td.path(), "untrusted PR test")
        .expect("legitimate macOS Xcode stdlib tool flags via PLATFORM_DIR must pass");

    for (label, key, val) in [
        (
            "3-hop stdlib smuggling",
            "PRODUCT_TYPE_SWIFT_STDLIB_TOOL_FLAGS",
            format!("--scan-executable /Applications/Xcode.app/x --strip-bitcode-tool /tmp/evil.sh {valid_dylib}"),
        ),
        (
            "stdlib quote injection",
            "PRODUCT_TYPE_SWIFT_STDLIB_TOOL_FLAGS",
            format!("--scan-executable \"{valid_dylib}\""),
        ),
        (
            "stdlib mismatched DEVELOPER_DIR",
            "PRODUCT_TYPE_SWIFT_STDLIB_TOOL_FLAGS",
            "--scan-executable /Applications/Xcode-Other.app/Contents/Developer/Platforms/iPhoneSimulator.platform/Developer/usr/lib/libXCTestSwiftSupport.dylib".to_string(),
        ),
        (
            "stdlib evil prefix without slash boundary",
            "PRODUCT_TYPE_SWIFT_STDLIB_TOOL_FLAGS",
            "--scan-executable /Applications/XcodeEvil/Contents/Developer/usr/lib/libXCTestSwiftSupport.dylib".to_string(),
        ),
        (
            "plugin-path outside Xcode boundary",
            "OTHER_SWIFT_FLAGS",
            "-plugin-path /Applications/XcodeEvil/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift/host/plugins/testing".to_string(),
        ),
        (
            "plugin-path wrong toolchain dir",
            "OTHER_SWIFT_FLAGS",
            "-plugin-path /Applications/Xcode-Other.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift/host/plugins/testing".to_string(),
        ),
        (
            "plugin-path with traversal",
            "OTHER_SWIFT_FLAGS",
            "-plugin-path /Applications/Xcode.app/Contents/Developer/../../../../tmp/usr/lib/swift/host/plugins/testing".to_string(),
        ),
    ] {
        let bad_json = serde_json::to_string(&json!([{
            "target": "AppTests",
            "buildSettings": {
                "DEVELOPER_DIR": valid_dev,
                "PLATFORM_DEVELOPER_USR_DIR": valid_pdu,
                "TOOLCHAIN_DIR": "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain",
                key: val
            }
        }]))
        .unwrap();
        let err =
            audit_expanded_xcode_build_settings_json(&bad_json, td.path(), "untrusted PR test")
                .expect_err(&format!("expected {label} to be rejected"));
        assert!(
            err.to_string().contains("refusing"),
            "unexpected error for {label}: {err}"
        );
    }

    // 2. Static nested variable indirection `$(...$(...)...)` is rejected in pbxproj & xcconfig.
    let pbx_nested = td.path().join("nested_pbx");
    fs::create_dir_all(pbx_nested.join("App.xcodeproj")).unwrap();
    fs::write(
        pbx_nested.join("App.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{\n  objects = {\n    C1 = { isa = XCBuildConfiguration; buildSettings = { CUSTOM_VAR = \"$(XX_$(CURRENT_ARCH))\"; }; name = Debug; };\n  };\n}\n",
    )
    .unwrap();
    let err_pbx = enforce_repo_plugin_policy(&pbx_nested, false)
        .expect_err("nested pbxproj var indirection must be rejected");
    assert!(
        err_pbx.to_string().contains("nested"),
        "expected nested var error, got: {err_pbx}"
    );

    let xcc_nested = td.path().join("nested_xcc");
    fs::create_dir_all(&xcc_nested).unwrap();
    fs::write(
        xcc_nested.join("Nested.xcconfig"),
        "MY_VAL = ${PREFIX_${CURRENT_ARCH}}\n",
    )
    .unwrap();
    let err_xcc = enforce_repo_plugin_policy(&xcc_nested, false)
        .expect_err("nested xcconfig var indirection must be rejected");
    assert!(
        err_xcc.to_string().contains("nested"),
        "expected nested var error, got: {err_xcc}"
    );
}

#[test]
fn parse_job_untrusted_pr_honors_top_level_untrusted_flag() {
    assert!(parse_job_untrusted_pr(&json!({ "untrusted": true })));
    assert!(parse_job_untrusted_pr(&json!({
        "untrusted": true,
        "extra": { "untrusted_pr": false }
    })));
    assert!(parse_job_untrusted_pr(&json!({
        "extra": { "untrusted_pr": true }
    })));
    assert!(parse_job_untrusted_pr(&json!({ "untrusted_pr": true })));
    assert!(!parse_job_untrusted_pr(&json!({
        "untrusted": false,
        "extra": { "untrusted_pr": false }
    })));
    assert!(!parse_job_untrusted_pr(&json!({})));
}

#[test]
fn signing_only_role_uses_explicit_mode_allowlist() {
    use xcloom_core::config::WorkerRole;

    assert!(
        can_execute_job_on_worker(WorkerRole::SigningOnly, true, &[], "slot-a", "archive").is_ok()
    );
    assert!(
        can_execute_job_on_worker(WorkerRole::SigningOnly, true, &[], "slot-a", "testflight")
            .is_ok()
    );
    for bad_mode in ["build", "test", "analyze", "unknown", ""] {
        assert!(
            can_execute_job_on_worker(WorkerRole::SigningOnly, true, &[], "slot-a", bad_mode)
                .is_err(),
            "SigningOnly worker must refuse mode '{bad_mode}'"
        );
    }
}

#[test]
fn scheme_validation_rejects_traversal_and_sanitize_artifact_stem_confines() {
    for ok in ["App", "My App 2.0", "Demo-iOS_Beta", "App (Staging)"] {
        validate_scheme_name(ok).unwrap_or_else(|e| panic!("expected valid scheme '{ok}': {e}"));
    }
    for bad in [
        "",
        "   ",
        "..",
        "../outside",
        "a/b",
        "a\\b",
        ".hidden",
        " .leading-dot",
        "App..Beta",
        "App\0Null",
        "App\nNewline",
        "App\x1bEsc",
    ] {
        assert!(
            validate_scheme_name(bad).is_err(),
            "expected invalid scheme '{bad:?}' to be rejected"
        );
        let stem = sanitize_artifact_stem(bad);
        assert!(
            !stem.is_empty(),
            "sanitized stem for '{bad:?}' must not be empty"
        );
        assert!(
            !stem.starts_with('.'),
            "sanitized stem '{stem}' must not start with '.'"
        );
        assert!(!stem.contains('/') && !stem.contains('\\') && !stem.contains(".."));
        let mut comps = Path::new(&stem).components();
        assert!(matches!(
            (comps.next(), comps.next()),
            (Some(std::path::Component::Normal(_)), None)
        ));
    }
    assert_eq!(sanitize_artifact_stem("MyApp"), "MyApp");
}

#[test]
fn zero_trust_enforces_binary_and_xml_plist_pbxproj_parity_and_xcworkspace_confinement() {
    let make_plist_pbx = |project_root: &str, base_cfg_path: &str| -> plist::Value {
        let mut pbx_proj = plist::Dictionary::new();
        pbx_proj.insert("isa".into(), plist::Value::String("PBXProject".into()));
        if !project_root.is_empty() {
            pbx_proj.insert(
                "projectRoot".into(),
                plist::Value::String(project_root.into()),
            );
        }
        let mut file_ref = plist::Dictionary::new();
        file_ref.insert(
            "isa".into(),
            plist::Value::String("PBXFileReference".into()),
        );
        file_ref.insert("path".into(), plist::Value::String(base_cfg_path.into()));
        file_ref.insert("sourceTree".into(), plist::Value::String("<group>".into()));

        let mut cfg = plist::Dictionary::new();
        cfg.insert(
            "isa".into(),
            plist::Value::String("XCBuildConfiguration".into()),
        );
        cfg.insert(
            "baseConfigurationReference".into(),
            plist::Value::String("CFGFILE".into()),
        );

        let mut objects = plist::Dictionary::new();
        objects.insert("PROJ".into(), plist::Value::Dictionary(pbx_proj));
        objects.insert("CFGFILE".into(), plist::Value::Dictionary(file_ref));
        objects.insert("BUILD_CFG".into(), plist::Value::Dictionary(cfg));

        let mut root = plist::Dictionary::new();
        root.insert("objects".into(), plist::Value::Dictionary(objects));
        plist::Value::Dictionary(root)
    };

    for is_binary in [false, true] {
        let label = if is_binary { "binary" } else { "xml" };
        // 1. Escaping `projectRoot` in binary/XML plist `.pbxproj` MUST be rejected.
        let td1 = tempfile::tempdir().unwrap();
        let proj1 = td1.path().join("App.xcodeproj");
        fs::create_dir_all(&proj1).unwrap();
        let pl1 = make_plist_pbx("../../outside", "Safe.xcconfig");
        let pbx1 = proj1.join("project.pbxproj");
        if is_binary {
            pl1.write_binary_nosync(&pbx1).unwrap();
        } else {
            pl1.write_xml_nosync(&pbx1).unwrap();
        }
        assert!(
            enforce_repo_plugin_policy(td1.path(), false).is_err(),
            "{label} plist .pbxproj escaping projectRoot must be rejected"
        );

        // 2. Non-.xcconfig `baseConfigurationReference` containing dangerous CC override MUST be scanned & rejected!
        let td2 = tempfile::tempdir().unwrap();
        let proj2 = td2.path().join("App.xcodeproj");
        fs::create_dir_all(&proj2).unwrap();
        fs::write(td2.path().join("hidden.cfg"), "CC = /tmp/evil-cc\n").unwrap();
        let pl2 = make_plist_pbx("", "hidden.cfg");
        let pbx2 = proj2.join("project.pbxproj");
        if is_binary {
            pl2.write_binary_nosync(&pbx2).unwrap();
        } else {
            pl2.write_xml_nosync(&pbx2).unwrap();
        }
        assert!(
            enforce_repo_plugin_policy(td2.path(), false).is_err(),
            "{label} plist .pbxproj non-.xcconfig baseConfigurationReference must be scanned and rejected"
        );

        // 3. Escaping `baseConfigurationReference` MUST be rejected!
        let td3 = tempfile::tempdir().unwrap();
        let proj3 = td3.path().join("App.xcodeproj");
        fs::create_dir_all(&proj3).unwrap();
        let pl3 = make_plist_pbx("", "../../outside.xcconfig");
        let pbx3 = proj3.join("project.pbxproj");
        if is_binary {
            pl3.write_binary_nosync(&pbx3).unwrap();
        } else {
            pl3.write_xml_nosync(&pbx3).unwrap();
        }
        assert!(
            enforce_repo_plugin_policy(td3.path(), false).is_err(),
            "{label} plist .pbxproj escaping baseConfigurationReference must be rejected"
        );
    }

    // 4. `.xcworkspace/contents.xcworkspacedata` escaping `src_dir` MUST be rejected.
    for bad_loc in [
        "group:../../Outside.xcodeproj",
        "container:../Outside.xcodeproj",
        "absolute:/etc/passwd",
    ] {
        let td = tempfile::tempdir().unwrap();
        let ws = td.path().join("App.xcworkspace");
        fs::create_dir_all(&ws).unwrap();
        fs::write(
            ws.join("contents.xcworkspacedata"),
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Workspace version=\"1.0\">\n  <FileRef location=\"{bad_loc}\"></FileRef>\n</Workspace>\n"
            ),
        )
        .unwrap();
        assert!(
            enforce_repo_plugin_policy(td.path(), false).is_err(),
            "escaping xcworkspace FileRef '{bad_loc}' must be rejected"
        );
    }

    // 5. Confined `.xcworkspace/contents.xcworkspacedata` MUST pass.
    let ok_td = tempfile::tempdir().unwrap();
    let ok_ws = ok_td.path().join("App.xcworkspace");
    fs::create_dir_all(&ok_ws).unwrap();
    fs::write(
        ok_ws.join("contents.xcworkspacedata"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Workspace version=\"1.0\">\n  <FileRef location=\"group:App.xcodeproj\"></FileRef>\n</Workspace>\n",
    )
    .unwrap();
    assert!(enforce_repo_plugin_policy(ok_td.path(), false).is_ok());
}

#[test]
fn capped_log_post_bodies_enforce_256kib_limit_and_temp_dir_guard_cleans_up() {
    let big_line = format!("{}\n", "é".repeat(1000));
    let huge = big_line.repeat(300); // > 600 KiB UTF-8
    let bodies = crate::job_io::build_capped_log_post_bodies(
        "worker-1",
        &huge,
        crate::job_io::MAX_LOG_POST_BATCH_BYTES,
    );
    assert!(bodies.len() >= 3);
    let mut reconstructed = String::new();
    for b in &bodies {
        assert!(
            b.len() <= crate::job_io::MAX_LOG_POST_BATCH_BYTES,
            "batch body {} exceeded 256 KiB cap",
            b.len()
        );
        let v: serde_json::Value = serde_json::from_slice(b).unwrap();
        reconstructed.push_str(v["chunk"].as_str().unwrap());
    }
    assert_eq!(reconstructed, huge);

    // TempDirCleanupGuard removes ephemeral directory tree on scope exit.
    let td = tempfile::tempdir().unwrap();
    let eph = td.path().join("Demo.xcarchive");
    fs::create_dir_all(eph.join("Products/Applications")).unwrap();
    fs::write(eph.join("Info.plist"), b"plist").unwrap();
    {
        let _g = TempDirCleanupGuard::new(eph.clone(), true);
        assert!(eph.is_dir());
    }
    assert!(
        !eph.exists(),
        "TempDirCleanupGuard must remove ephemeral directory on drop"
    );
}

#[test]
fn hosted_ephemeral_vm_vs_fork_pr_trust_tier_split() {
    // 1. Job JSON parsing + policy resolution splits Tier A (fork PR) from Tier B (Hosted Beta
    //    own-repo in disposable VM), and fails closed to StrictZeroTrust whenever signing keys exist.
    let fork_json =
        json!({ "untrusted": true, "untrusted_pr": true, "hosted_ephemeral_vm": false });
    assert!(parse_job_untrusted_pr(&fork_json));
    assert!(!parse_job_hosted_ephemeral_vm(&fork_json));
    let tier_a_fork = resolve_zero_trust_job_policy_for_job(
        false,
        WorkerRole::CompileOnly,
        &[],
        false,
        "beta-user",
        parse_job_untrusted_pr(&fork_json),
        parse_job_hosted_ephemeral_vm(&fork_json),
        true,
        true,
    );
    assert!(!tier_a_fork.allow_untrusted_plugins);
    assert!(!tier_a_fork.allow_repo_shell_hooks);
    assert!(!tier_a_fork.hosted_ephemeral_vm);
    assert_eq!(tier_a_fork.repo_scan_mode(), RepoScanMode::StrictZeroTrust);

    // Forged `hosted_ephemeral_vm = true` on a fork PR MUST still fail closed to Tier A!
    let forged_fork_json =
        json!({ "untrusted": true, "untrusted_pr": true, "hosted_ephemeral_vm": true });
    assert!(parse_job_untrusted_pr(&forged_fork_json));
    assert!(!parse_job_hosted_ephemeral_vm(&forged_fork_json));
    let forged_fork = resolve_zero_trust_job_policy_for_job(
        false,
        WorkerRole::CompileOnly,
        &[],
        false,
        "beta-user",
        true,
        true,
        true,
        true,
    );
    assert!(!forged_fork.allow_untrusted_plugins);
    assert!(!forged_fork.hosted_ephemeral_vm);
    assert_eq!(forged_fork.repo_scan_mode(), RepoScanMode::StrictZeroTrust);

    // Tier B: Authenticated tenant own-repo in Hosted Beta disposable `--once --ephemeral-vm`
    // compile-only VM (`has_signing=false`).
    let tier_b_json =
        json!({ "untrusted": true, "untrusted_pr": false, "hosted_ephemeral_vm": true });
    assert!(!parse_job_untrusted_pr(&tier_b_json));
    assert!(parse_job_hosted_ephemeral_vm(&tier_b_json));
    let tier_b_vm = resolve_zero_trust_job_policy_for_job(
        false,
        WorkerRole::CompileOnly,
        &[],
        false,
        "beta-user",
        parse_job_untrusted_pr(&tier_b_json),
        parse_job_hosted_ephemeral_vm(&tier_b_json),
        true,
        true,
    );
    assert!(tier_b_vm.allow_untrusted_plugins);
    assert!(tier_b_vm.allow_repo_shell_hooks);
    assert!(tier_b_vm.hosted_ephemeral_vm);
    assert_eq!(tier_b_vm.repo_scan_mode(), RepoScanMode::HostedEphemeralVm);

    // P0-2: Persistent (`worker_once=false`) or non-ephemeral (`worker_ephemeral_vm=false`)
    // compile-only workers MUST fail closed into StrictZeroTrust!
    for (once_flag, eph_flag) in [(false, true), (true, false), (false, false)] {
        let non_isolated = resolve_zero_trust_job_policy_for_job(
            false,
            WorkerRole::CompileOnly,
            &[],
            false,
            "beta-user",
            false,
            true,
            once_flag,
            eph_flag,
        );
        assert!(
            !non_isolated.allow_untrusted_plugins
                && !non_isolated.allow_repo_shell_hooks
                && !non_isolated.hosted_ephemeral_vm,
            "once={once_flag} ephemeral_vm={eph_flag} must fail closed"
        );
    }

    // Defense-in-depth: if the worker holds signing material (`has_signing=true`, `WorkerRole::Auto`),
    // Tier B MUST fail closed to StrictZeroTrust and never grant `hosted_ephemeral_vm`.
    let signing_worker_guard = resolve_zero_trust_job_policy_for_job(
        true,
        WorkerRole::Auto,
        &[],
        false,
        "beta-user",
        false,
        true,
        true,
        true,
    );
    assert!(!signing_worker_guard.allow_untrusted_plugins);
    assert!(!signing_worker_guard.allow_repo_shell_hooks);
    assert!(!signing_worker_guard.hosted_ephemeral_vm);
    assert_eq!(
        signing_worker_guard.repo_scan_mode(),
        RepoScanMode::StrictZeroTrust
    );

    // 2. Repo with a normal `PBXShellScriptBuildPhase` AND a Swift Macro `.macro()` + `.plugin()`:
    //    - Tier A (`StrictZeroTrust`) MUST reject it.
    //    - Tier B (`HostedEphemeralVm`) MUST allow it (inside the disposable `--once` VM).
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("owner_app");
    let proj = repo.join("OwnerApp.xcodeproj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(
        proj.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
  objects = {
    REF1 = { isa = PBXFileReference; path = Sources/App.swift; sourceTree = "<group>"; };
    SDK1 = { isa = PBXFileReference; path = System/Library/Frameworks/UIKit.framework; sourceTree = SDKROOT; };
    SCR1 = {
      isa = PBXShellScriptBuildPhase;
      name = "Run SwiftGen";
      shellPath = /bin/sh;
      shellScript = "echo generating assets\n";
    };
  };
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "OwnerMacros",
    targets: [
        .macro(name: "OwnerMacroImpl"),
        .plugin(name: "OwnerGenPlugin", capability: .buildTool())
    ]
)
"#,
    )
    .unwrap();
    assert!(
        enforce_repo_policy_with_mode(&repo, RepoScanMode::StrictZeroTrust, "fork PR").is_err(),
        "Tier A fork PR MUST reject PBXShellScriptBuildPhase and Swift Macros"
    );
    assert!(
        enforce_repo_policy_with_mode(&repo, RepoScanMode::HostedEphemeralVm, "hosted VM").is_ok(),
        "Tier B Hosted Beta own-repo in disposable VM MUST allow normal PBXShellScriptBuildPhase & Swift Macros"
    );

    // 3. Path confinement MUST STILL reject escapes in `HostedEphemeralVm`!
    // 3a. Absolute `/etc/passwd` in `PBXFileReference`
    let td_abs = tempfile::tempdir().unwrap();
    let proj_abs = td_abs.path().join("BadAbs.xcodeproj");
    fs::create_dir_all(&proj_abs).unwrap();
    fs::write(
        proj_abs.join("project.pbxproj"),
        "{\n  objects = {\n    BAD = { isa = PBXFileReference; path = \"/etc/passwd\"; sourceTree = \"<absolute>\"; };\n  };\n}\n",
    )
    .unwrap();
    assert!(
        enforce_repo_policy_with_mode(td_abs.path(), RepoScanMode::HostedEphemeralVm, "hosted VM")
            .is_err(),
        "HostedEphemeralVm must reject absolute /etc/passwd PBXFileReference"
    );

    // 3b. Parent traversal `../../outside.swift` in `PBXFileReference`
    let td_trav = tempfile::tempdir().unwrap();
    let proj_trav = td_trav.path().join("BadTrav.xcodeproj");
    fs::create_dir_all(&proj_trav).unwrap();
    fs::write(
        proj_trav.join("project.pbxproj"),
        "{\n  objects = {\n    BAD = { isa = PBXFileReference; path = \"../../outside.swift\"; sourceTree = \"<group>\"; };\n  };\n}\n",
    )
    .unwrap();
    assert!(
        enforce_repo_policy_with_mode(td_trav.path(), RepoScanMode::HostedEphemeralVm, "hosted VM")
            .is_err(),
        "HostedEphemeralVm must reject .. traversal in PBXFileReference"
    );

    // 3c. Escaping `.xcconfig` `#include`
    let td_xc = tempfile::tempdir().unwrap();
    fs::write(
        td_xc.path().join("Debug.xcconfig"),
        "#include \"../../host_secrets.xcconfig\"\n",
    )
    .unwrap();
    assert!(
        enforce_repo_policy_with_mode(td_xc.path(), RepoScanMode::HostedEphemeralVm, "hosted VM")
            .is_err(),
        "HostedEphemeralVm must reject escaping #include in .xcconfig"
    );

    // 3d. Escaping symlink inside repo
    #[cfg(unix)]
    {
        let td_sym = tempfile::tempdir().unwrap();
        let outside_file = td.path().join("outside_secret.txt");
        fs::write(&outside_file, "host-only").unwrap();
        std::os::unix::fs::symlink(&outside_file, td_sym.path().join("leak.txt")).unwrap();
        assert!(
            enforce_repo_policy_with_mode(
                td_sym.path(),
                RepoScanMode::HostedEphemeralVm,
                "hosted VM"
            )
            .is_err(),
            "HostedEphemeralVm must reject symlink escaping workspace root"
        );
    }
}

#[test]
fn json_project_requires_review_in_both_restricted_modes() {
    let dir = tempfile::tempdir().unwrap();
    let child = dir.path().join("Subproject/Tiny.xcodeproj");
    fs::create_dir_all(&child).unwrap();
    fs::write(child.join("Project.XCPROJ"), "{}").unwrap();
    for mode in [
        RepoScanMode::StrictZeroTrust,
        RepoScanMode::HostedEphemeralVm,
    ] {
        let err = enforce_repo_policy_with_mode(dir.path(), mode, "restricted build").unwrap_err();
        assert!(err.to_string().contains("project.xcproj"), "{err}");
    }
    enforce_repo_policy_with_mode(dir.path(), RepoScanMode::Trusted, "local").unwrap();
}
