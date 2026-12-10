#![cfg(all(target_os = "macos", feature = "oracle-tests"))]
//! Real-toolchain T1 archive oracle for `assemble_and_stamp_archive_from_products` and
//! `verify_direct_archive` (per XCL-REL-047).
//!
//! Compiles real `iphoneos` `arm64` Mach-O binaries with `/usr/bin/xcrun --sdk iphoneos clang`
//! (main `.app` executable, source-built `AppCore.framework`, source-built `libHelper.dylib`, and
//! a prebuilt `PrebuiltSDK.framework` without a `.dSYM`), generates real `.dSYM` bundles via
//! `/usr/bin/xcrun dsymutil`, assembles an `.xcarchive` with
//! `assemble_and_stamp_archive_from_products`, verifies ad-hoc signature + per-slice UUID parity
//! via `verify_direct_archive`, and confirms that a mismatched `libHelper.dylib.dSYM` fails
//! explicitly.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use xcloom_core::config::ApplePlatform;
use xcloom_pack::archive::{assemble_and_stamp_archive_from_products, AssembleArchiveOptions};
use xcloom_worker::local_pipeline::verify_direct_archive;

fn iphoneos_sdk() -> String {
    let out = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphoneos", "--show-sdk-path"])
        .output()
        .expect("xcrun --sdk iphoneos --show-sdk-path");
    assert!(
        out.status.success(),
        "failed to locate iphoneos SDK: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn write_plist(path: &Path, bundle_id: &str, exec: &str, pkg_type: &str) {
    let mut d = plist::Dictionary::new();
    d.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String(bundle_id.into()),
    );
    d.insert(
        "CFBundleExecutable".into(),
        plist::Value::String(exec.into()),
    );
    d.insert(
        "CFBundlePackageType".into(),
        plist::Value::String(pkg_type.into()),
    );
    d.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String("1.0".into()),
    );
    d.insert("CFBundleVersion".into(), plist::Value::String("1".into()));
    d.insert(
        "MinimumOSVersion".into(),
        plist::Value::String("16.0".into()),
    );
    plist::Value::Dictionary(d).to_file_xml(path).unwrap();
}

fn compile_c_dylib(sdk: &str, src: &Path, out_bin: &Path, install_name: &str) {
    let status = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "iphoneos",
            "clang",
            "-g",
            "-arch",
            "arm64",
            "-isysroot",
            sdk,
            "-mios-version-min=16.0",
            "-dynamiclib",
            "-install_name",
            install_name,
            "-o",
        ])
        .arg(out_bin)
        .arg(src)
        .output()
        .expect("xcrun clang dylib");
    assert!(
        status.status.success(),
        "clang dylib failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
}

fn run_dsymutil(bin: &Path, out_dsym: &Path) {
    let out = Command::new("/usr/bin/xcrun")
        .args(["dsymutil"])
        .arg(bin)
        .arg("-o")
        .arg(out_dsym)
        .output()
        .expect("xcrun dsymutil");
    assert!(
        out.status.success(),
        "dsymutil failed for {}: {}",
        bin.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn real_toolchain_archive_assembly_and_dsym_uuid_verification() {
    let sdk = iphoneos_sdk();
    let td = tempfile::tempdir().expect("tempdir");
    let src_dir = td.path().join("src");
    let dd_dir = td.path().join("DerivedData");
    let prod_dir = dd_dir.join("Build/Products/Release-iphoneos");
    let app_dir = prod_dir.join("OracleApp.app");
    let fw_dir = app_dir.join("Frameworks/AppCore.framework");
    let prebuilt_dir = app_dir.join("Frameworks/PrebuiltSDK.framework");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&fw_dir).unwrap();
    fs::create_dir_all(&prebuilt_dir).unwrap();

    // 1. Source-built dynamic framework + dSYM.
    let core_c = src_dir.join("core.c");
    fs::write(&core_c, "int app_core_value(void) { return 42; }\n").unwrap();
    let fw_bin = fw_dir.join("AppCore");
    compile_c_dylib(&sdk, &core_c, &fw_bin, "@rpath/AppCore.framework/AppCore");
    write_plist(
        &fw_dir.join("Info.plist"),
        "dev.xcloom.oracle.AppCore",
        "AppCore",
        "FMWK",
    );
    run_dsymutil(&fw_bin, &prod_dir.join("AppCore.framework.dSYM"));

    // 2. Source-built standalone dylib + dSYM.
    let helper_c = src_dir.join("helper.c");
    fs::write(
        &helper_c,
        "int helper_add(int a, int b) { return a + b; }\n",
    )
    .unwrap();
    let helper_bin = app_dir.join("Frameworks/libHelper.dylib");
    compile_c_dylib(&sdk, &helper_c, &helper_bin, "@rpath/libHelper.dylib");
    run_dsymutil(&helper_bin, &prod_dir.join("libHelper.dylib.dSYM"));

    // 3. Prebuilt third-party framework WITHOUT a dSYM (mirrors real XCFramework embedding).
    let prebuilt_c = src_dir.join("prebuilt.c");
    fs::write(&prebuilt_c, "int prebuilt_ver(void) { return 7; }\n").unwrap();
    let prebuilt_bin = prebuilt_dir.join("PrebuiltSDK");
    compile_c_dylib(
        &sdk,
        &prebuilt_c,
        &prebuilt_bin,
        "@rpath/PrebuiltSDK.framework/PrebuiltSDK",
    );
    write_plist(
        &prebuilt_dir.join("Info.plist"),
        "dev.xcloom.oracle.PrebuiltSDK",
        "PrebuiltSDK",
        "FMWK",
    );

    // 4. Main executable linking AppCore + libHelper + PrebuiltSDK, plus its dSYM.
    let main_c = src_dir.join("main.c");
    fs::write(
        &main_c,
        "extern int app_core_value(void);\nextern int helper_add(int, int);\nextern int prebuilt_ver(void);\nint main(void) { return app_core_value() + helper_add(1, 2) + prebuilt_ver(); }\n",
    )
    .unwrap();
    let app_bin = app_dir.join("OracleApp");
    let link = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "iphoneos",
            "clang",
            "-g",
            "-arch",
            "arm64",
            "-isysroot",
            &sdk,
            "-mios-version-min=16.0",
            "-F",
        ])
        .arg(app_dir.join("Frameworks"))
        .args(["-L"])
        .arg(app_dir.join("Frameworks"))
        .args([
            "-framework",
            "AppCore",
            "-framework",
            "PrebuiltSDK",
            "-lHelper",
            "-Wl,-rpath,@executable_path/Frameworks",
            "-o",
        ])
        .arg(&app_bin)
        .arg(&main_c)
        .output()
        .expect("xcrun clang app");
    assert!(
        link.status.success(),
        "clang app link failed: {}",
        String::from_utf8_lossy(&link.stderr)
    );
    write_plist(
        &app_dir.join("Info.plist"),
        "dev.xcloom.oracle.App",
        "OracleApp",
        "APPL",
    );
    run_dsymutil(&app_bin, &prod_dir.join("OracleApp.app.dSYM"));

    // 5. Assemble .xcarchive via production assemble_and_stamp_archive_from_products.
    let archive_out = td.path().join("Out/OracleApp.xcarchive");
    fs::create_dir_all(archive_out.parent().unwrap()).unwrap();
    let opts = AssembleArchiveOptions {
        archive_path: archive_out.clone(),
        build_number: "1".into(),
        commit_sha: String::new(),
        commit_plist_key: None,
        resign_identity: String::new(),
        assemble_from_derived_data: None,
        configuration: "Release".into(),
        scheme: "OracleApp".into(),
        platform: ApplePlatform::Ios,
        allow_async_dsym: false,
        skip_resign: true,
        extra_app_info_plist_defaults: BTreeMap::new(),
    };
    let _rep =
        assemble_and_stamp_archive_from_products(&opts, &prod_dir, None).expect("assemble archive");
    assert!(archive_out.join("dSYMs/OracleApp.app.dSYM").is_dir());
    assert!(archive_out.join("dSYMs/AppCore.framework.dSYM").is_dir());
    assert!(archive_out.join("dSYMs/libHelper.dylib.dSYM").is_dir());
    assert!(!archive_out
        .join("dSYMs/PrebuiltSDK.framework.dSYM")
        .exists());

    // Ad-hoc sign the assembled app + nested frameworks/dylibs via real xcloom-sign pure-Rust signer.
    let archived_app = archive_out.join("Products/Applications/OracleApp.app");
    xcloom_sign::sign_app_tree_pure(
        &archived_app,
        "",
        &BTreeMap::new(),
        &xcloom_sign::SigningMaterial::AdHoc,
    )
    .expect("sign assembled archive app");

    // 6. Real verification must pass with source-built framework + dylib dSYMs AND prebuilt
    //    framework without dSYM.
    verify_direct_archive(&archive_out, ApplePlatform::Ios, false)
        .expect("real-toolchain archive must pass verify_direct_archive");

    // 7. Negative check: rebuild libHelper.dylib with different code -> different real LC_UUID,
    //    overwrite dSYMs/libHelper.dylib.dSYM -> verify_direct_archive must fail explicitly.
    let helper2_c = src_dir.join("helper2.c");
    fs::write(
        &helper2_c,
        "int helper_add(int a, int b) { return a + b + 99; }\n",
    )
    .unwrap();
    let helper2_bin = td.path().join("libHelper2.dylib");
    compile_c_dylib(&sdk, &helper2_c, &helper2_bin, "@rpath/libHelper.dylib");
    let stale_dsym = archive_out.join("dSYMs/libHelper.dylib.dSYM");
    fs::remove_dir_all(&stale_dsym).unwrap();
    run_dsymutil(&helper2_bin, &stale_dsym);

    let err = format!(
        "{:#}",
        verify_direct_archive(&archive_out, ApplePlatform::Ios, false)
            .expect_err("mismatched real dsymutil dSYM for libHelper.dylib must fail")
    );
    assert!(
        err.contains("Frameworks/libHelper.dylib") && err.contains("dSYM UUID mismatch"),
        "unexpected mismatch error: {err}"
    );
}
