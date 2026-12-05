//! T1 oracle: Ld.xcspec settings outside OTHER_LDFLAGS reach the real linker.
//!
//! A macOS XcodeGen app links `-lvendor` from a static library that clang and libtool build at
//! test time under `Vendor/lib`, found only through `LIBRARY_SEARCH_PATHS = $(SRCROOT)/Vendor/lib`
//! (without the `-L` the link fails). `EXPORTED_SYMBOLS_FILE` keeps one of two `@_cdecl`
//! functions exported; `nm -gU` on the built executable is the judge. Preflight must accept the
//! project (both settings used to make `--engine auto` fall back to xcodebuild).

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::fs;
use std::path::Path;
use std::process::Command;
use xcloom_core::config::ApplePlatform;
use xcloom_direct::direct_macos::{build_macos_direct, MacosDirectBuildOptions};
use xcloom_direct::LinuxProjectKind;

fn run(cmd: &mut Command) -> String {
    let out = cmd.output().expect("spawn tool");
    assert!(
        out.status.success(),
        "{cmd:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn write_fixture(repo: &Path, settings: &str) {
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(repo.join("Vendor/lib")).unwrap();
    fs::write(
        repo.join("project.yml"),
        format!(
            "name: LdSettings
options:
  bundleIdPrefix: dev.xcloom.fixture
  deploymentTarget:
    macOS: \"14.0\"
targets:
  LdSettings:
    type: application
    platform: macOS
    sources: [Sources]
    settings:
      base:
        GENERATE_INFOPLIST_FILE: YES
        CODE_SIGN_IDENTITY: \"-\"
        MARKETING_VERSION: \"1.0\"
        OTHER_LDFLAGS: \"-lvendor\"
{settings}"
        ),
    )
    .unwrap();
    fs::write(
        repo.join("Sources/main.swift"),
        r#"@_silgen_name("vendor_answer") func vendor_answer() -> Int32

@_cdecl("xcloom_exported_marker") public func exportedMarker() -> Int32 { vendor_answer() + 1 }
@_cdecl("xcloom_hidden_marker") public func hiddenMarker() -> Int32 { vendor_answer() + 2 }

print(exportedMarker() + hiddenMarker())
"#,
    )
    .unwrap();
    fs::write(repo.join("exports.txt"), "_xcloom_exported_marker\n").unwrap();

    // A real static library, built with the toolchain the engine uses.
    let c = repo.join("Vendor/vendor.c");
    fs::write(&c, "int vendor_answer(void) { return 41; }\n").unwrap();
    let o = repo.join("Vendor/vendor.o");
    run(Command::new("/usr/bin/xcrun")
        .args(["clang", "-c", "-target"])
        .arg(format!(
            "{}-apple-macos14.0",
            if cfg!(target_arch = "aarch64") {
                "arm64"
            } else {
                "x86_64"
            }
        ))
        .arg(&c)
        .arg("-o")
        .arg(&o));
    run(Command::new("/usr/bin/xcrun")
        .args(["libtool", "-static", "-o"])
        .arg(repo.join("Vendor/lib/libvendor.a"))
        .arg(&o));
}

fn build(repo: &Path, work: &Path) -> anyhow::Result<std::path::PathBuf> {
    let mut opts = MacosDirectBuildOptions::new(repo, work.join("work"), work.join("cache"));
    opts.project_kind = LinuxProjectKind::XcodeGen;
    opts.platform = ApplePlatform::MacOs;
    opts.configuration = "Debug".into();
    opts.global_cache_dir = None;
    opts.code_sign = true;
    let res = build_macos_direct(&opts)?;
    Ok(res.app_path.join("Contents/MacOS/LdSettings"))
}

#[test]
fn library_search_paths_and_exported_symbols_reach_the_linker() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("LdSettings");
    write_fixture(
        &repo,
        "        LIBRARY_SEARCH_PATHS: \"$(inherited) $(SRCROOT)/Vendor/lib\"
        EXPORTED_SYMBOLS_FILE: exports.txt
",
    );
    let pre = xcloom_direct::direct_macos::preflight_direct_macos_eligibility(
        &repo,
        None,
        "LdSettings",
        ApplePlatform::MacOs,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    let reasons = format!("{pre:?}");
    assert!(
        !reasons.contains("LIBRARY_SEARCH_PATHS") && !reasons.contains("EXPORTED_SYMBOLS_FILE"),
        "preflight still rejects the link settings: {reasons}"
    );

    let exe = build(&repo, td.path()).expect("direct build with LIBRARY_SEARCH_PATHS");
    let exported = run(Command::new("/usr/bin/xcrun").args(["nm", "-gU"]).arg(&exe));
    assert!(exported.contains("_xcloom_exported_marker"), "{exported}");
    assert!(!exported.contains("_xcloom_hidden_marker"), "{exported}");
    let out = run(&mut Command::new(&exe));
    assert_eq!(out.trim(), "85");
}

#[test]
fn without_the_search_path_the_real_link_fails() {
    // Control: the fixture links only because of LIBRARY_SEARCH_PATHS, and without the symbol
    // list both markers are exported, so the assertions above are not vacuous.
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("LdSettings");
    write_fixture(&repo, "");
    let err = build(&repo, td.path()).expect_err("link without -L must fail");
    assert!(format!("{err:#}").contains("vendor"), "{err:#}");

    let td2 = tempfile::tempdir().unwrap();
    let repo2 = td2.path().join("LdSettings");
    write_fixture(
        &repo2,
        "        LIBRARY_SEARCH_PATHS: \"$(SRCROOT)/Vendor/lib\"
",
    );
    let exe = build(&repo2, td2.path()).expect("direct build without a symbol list");
    let exported = run(Command::new("/usr/bin/xcrun").args(["nm", "-gU"]).arg(&exe));
    assert!(exported.contains("_xcloom_hidden_marker"), "{exported}");
}

#[test]
fn in_place_edits_of_the_symbol_list_and_the_library_relink() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("LdSettings");
    write_fixture(
        &repo,
        "        LIBRARY_SEARCH_PATHS: \"$(SRCROOT)/Vendor/lib\"
        EXPORTED_SYMBOLS_FILE: exports.txt
",
    );
    let exe = build(&repo, td.path()).expect("first build");
    let nm = |exe: &Path| run(Command::new("/usr/bin/xcrun").args(["nm", "-gU"]).arg(exe));
    assert!(!nm(&exe).contains("_xcloom_hidden_marker"));
    assert_eq!(run(&mut Command::new(&exe)).trim(), "85");

    // The symbol list is a link input: editing it in place must not reuse the old link.
    fs::write(
        repo.join("exports.txt"),
        "_xcloom_exported_marker\n_xcloom_hidden_marker\n",
    )
    .unwrap();
    let exe = build(&repo, td.path()).expect("build after the symbol list edit");
    assert!(nm(&exe).contains("_xcloom_hidden_marker"));

    // So is the library -lvendor finds in LIBRARY_SEARCH_PATHS: rebuild it in place.
    let c = repo.join("Vendor/vendor.c");
    fs::write(&c, "int vendor_answer(void) { return 51; }\n").unwrap();
    let o = repo.join("Vendor/vendor.o");
    run(Command::new("/usr/bin/xcrun")
        .args(["clang", "-c", "-target"])
        .arg(format!(
            "{}-apple-macos14.0",
            if cfg!(target_arch = "aarch64") {
                "arm64"
            } else {
                "x86_64"
            }
        ))
        .arg(&c)
        .arg("-o")
        .arg(&o));
    let lib = repo.join("Vendor/lib/libvendor.a");
    fs::remove_file(&lib).unwrap();
    run(Command::new("/usr/bin/xcrun")
        .args(["libtool", "-static", "-o"])
        .arg(&lib)
        .arg(&o));
    let exe = build(&repo, td.path()).expect("build after the library edit");
    assert_eq!(run(&mut Command::new(&exe)).trim(), "105");
}

#[test]
fn separate_symbol_edit_falls_back_instead_of_exporting_everything() {
    // Xcode applies the list with nmedit after linking when SEPARATE_SYMBOL_EDIT = YES; the
    // engine does not run nmedit, so preflight must send the target to xcodebuild.
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("LdSettings");
    write_fixture(
        &repo,
        "        LIBRARY_SEARCH_PATHS: \"$(SRCROOT)/Vendor/lib\"
        EXPORTED_SYMBOLS_FILE: exports.txt
        SEPARATE_SYMBOL_EDIT: YES
",
    );
    let pre = xcloom_direct::direct_macos::preflight_direct_macos_eligibility(
        &repo,
        None,
        "LdSettings",
        ApplePlatform::MacOs,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    let reasons = format!("{pre:?}");
    assert!(
        reasons.contains("Fallback") && reasons.contains("SEPARATE_SYMBOL_EDIT"),
        "{reasons}"
    );
    let err = build(&repo, td.path()).expect_err("--engine direct must refuse it");
    assert!(
        format!("{err:#}").contains("SEPARATE_SYMBOL_EDIT"),
        "{err:#}"
    );
}
