use super::*;
use std::fs;

fn settings(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    let mut m: BTreeMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    m.entry("SRCROOT".into()).or_insert_with(|| "/Proj".into());
    m.entry("PLATFORM_NAME".into())
        .or_insert_with(|| "iphonesimulator".into());
    // A target's own SDKROOT is a name, not a path; it must not shadow the toolchain directory.
    m.entry("SDKROOT".into())
        .or_insert_with(|| "iphonesimulator".into());
    m
}

fn tc() -> ToolchainVars {
    ToolchainVars::new(
        Path::new("/X/SDKs/iPhoneSimulator.sdk"),
        Path::new("/X/Toolchains/XcodeDefault.xctoolchain/usr"),
        Path::new("/X/Developer"),
        Path::new("/X/Platforms/iPhoneSimulator.platform/Developer"),
    )
}

#[test]
fn library_search_paths_expand_toolchain_and_project_dirs_and_skip_build_products() {
    let s = settings(&[(
        "LIBRARY_SEARCH_PATHS",
        "$(inherited) \"$(SRCROOT)/Vendor/lib\" Libs $(TOOLCHAIN_DIR)/usr/lib/swift/$(PLATFORM_NAME) \"$(SDKROOT)/usr/lib/swift\" \"${PODS_CONFIGURATION_BUILD_DIR}/AFNetworking\" $(BUILT_PRODUCTS_DIR) Libs/ ${inherited}",
    )]);
    let got: Vec<PathBuf> = library_search_paths(&s, Path::new("/Proj"))
        .unwrap()
        .iter()
        .map(|p| tc().path(p))
        .collect();
    assert_eq!(
        got,
        vec![
            PathBuf::from("/Proj/Vendor/lib"),
            PathBuf::from("/Proj/Libs"),
            PathBuf::from("/X/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift/iphonesimulator"),
            PathBuf::from("/X/SDKs/iPhoneSimulator.sdk/usr/lib/swift"),
        ]
    );
    // Unknown settings and the recursive form fall back instead of being dropped.
    for bad in ["$(MY_VENDOR_DIR)/lib", "$(SRCROOT)/Vendor/**"] {
        let s = settings(&[("LIBRARY_SEARCH_PATHS", bad)]);
        assert!(
            library_search_paths(&s, Path::new("/Proj")).is_err(),
            "{bad}"
        );
        assert_eq!(link_setting_issues(&s).len(), 1, "{bad}");
    }
    assert!(library_search_paths(&settings(&[]), Path::new("/Proj"))
        .unwrap()
        .is_empty());
}

#[test]
fn symbol_list_files_follow_ld_xcspec_and_refuse_separate_symbol_edit() {
    let s = settings(&[
        ("EXPORTED_SYMBOLS_FILE", "$(SRCROOT)/exports.txt"),
        ("UNEXPORTED_SYMBOLS_FILE", "hidden.txt"),
    ]);
    assert_eq!(
        symbols_list_files(&s, Path::new("/Proj")).unwrap(),
        vec![
            (
                "-exported_symbols_list",
                LdPath::Project(PathBuf::from("/Proj/exports.txt"))
            ),
            (
                "-unexported_symbols_list",
                LdPath::Project(PathBuf::from("/Proj/hidden.txt"))
            ),
        ]
    );
    // nmedit after the link is not reproduced: fall back rather than export every symbol.
    let mut separate = s.clone();
    separate.insert("SEPARATE_SYMBOL_EDIT".into(), "YES".into());
    assert_eq!(
        link_setting_issues(&separate),
        vec![("SEPARATE_SYMBOL_EDIT".to_string(), "YES".to_string())]
    );
    // Without a list, SEPARATE_SYMBOL_EDIT does nothing.
    assert!(link_setting_issues(&settings(&[("SEPARATE_SYMBOL_EDIT", "YES")])).is_empty());
    let bad = settings(&[("EXPORTED_SYMBOLS_FILE", "$(GEN_DIR)/x.exp")]);
    assert_eq!(
        link_setting_issues(&bad),
        vec![(
            "EXPORTED_SYMBOLS_FILE".to_string(),
            "$(GEN_DIR)/x.exp".to_string()
        )]
    );
}

#[test]
fn reexports_and_install_names_match_xcode() {
    let s = settings(&[
        (
            "REEXPORTED_FRAMEWORK_NAMES",
            "$(inherited) Core $(EXTRA_FW)",
        ),
        ("EXTRA_FW", "Extras"),
        ("REEXPORTED_LIBRARY_NAMES", "z"),
    ]);
    assert_eq!(
        reexport_args(&s).unwrap(),
        [
            "-Xlinker",
            "-reexport_framework",
            "-Xlinker",
            "Core",
            "-Xlinker",
            "-reexport_framework",
            "-Xlinker",
            "Extras",
            "-Xlinker",
            "-reexport-lz"
        ]
    );
    // A response file, an option or a path never reaches the linker as a name.
    for bad in ["@/tmp/evil.rsp", "-sectcreate", "../Other", "$(UNKNOWN)"] {
        let s = settings(&[("REEXPORTED_LIBRARY_NAMES", bad)]);
        assert!(reexport_args(&s).is_err(), "{bad}");
        assert_eq!(link_setting_issues(&s).len(), 1, "{bad}");
    }
    let name = |pairs: &[(&str, &str)]| dylib_install_name(&settings(pairs), "Kit.framework/Kit");
    assert_eq!(name(&[]).unwrap(), "@rpath/Kit.framework/Kit");
    assert_eq!(
        name(&[("DYLIB_INSTALL_NAME_BASE", "@rpath")]).unwrap(),
        "@rpath/Kit.framework/Kit"
    );
    assert_eq!(
        name(&[("DYLIB_INSTALL_NAME_BASE", "@executable_path/../Frameworks/")]).unwrap(),
        "@executable_path/../Frameworks/Kit.framework/Kit"
    );
    assert_eq!(
        name(&[("LD_DYLIB_INSTALL_NAME", "@loader_path/$(EXECUTABLE_PATH)")]).unwrap(),
        "@loader_path/Kit.framework/Kit"
    );
    assert_eq!(
        name(&[("LD_DYLIB_INSTALL_NAME", "$(inherited)")]).unwrap(),
        "@rpath/Kit.framework/Kit"
    );
    assert!(name(&[("LD_DYLIB_INSTALL_NAME", "$(MY_BASE)/Kit")]).is_err());
}

#[test]
fn link_inputs_are_the_symbol_lists_and_the_libraries_l_finds() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    for f in [
        "Vendor/a/libfoo.a",
        "Vendor/b/libfoo.dylib",
        "Vendor/b/libbar.tbd",
        "Other/libqux.a",
        "Vendor/b/libphase.a",
        "exports.txt",
    ] {
        fs::create_dir_all(root.join(f).parent().unwrap()).unwrap();
        fs::write(root.join(f), "x").unwrap();
    }
    let mut s = settings(&[
        (
            "LIBRARY_SEARCH_PATHS",
            "Vendor/a Vendor/b $(SDKROOT)/usr/lib",
        ),
        ("EXPORTED_SYMBOLS_FILE", "exports.txt"),
        ("REEXPORTED_LIBRARY_NAMES", "bar"),
    ]);
    s.insert("SRCROOT".into(), root.display().to_string());
    let ldflags: Vec<String> = [
        "-lfoo",
        "-Xlinker",
        "-weak-lqux",
        "-L",
        "Other",
        "-lsystem_only",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    // `libphase.a` comes from the Link Binary With Libraries phase.
    let got = link_setting_inputs(&s, &ldflags, &["phase".to_string()], root);
    assert_eq!(
        got.files,
        [
            root.join("exports.txt"),
            // Vendor/a comes first, so its archive wins over Vendor/b's dylib.
            root.join("Vendor/a/libfoo.a"),
            root.join("Other/libqux.a"),
            root.join("Vendor/b/libbar.tbd"),
            root.join("Vendor/b/libphase.a"),
        ]
    );
    assert_eq!(
        got.search_dirs,
        [
            root.join("Vendor/a"),
            root.join("Vendor/b"),
            root.join("Other")
        ]
    );
}

#[test]
fn generate_profiling_code_accepts_no_and_fails_closed_on_yes_or_invalid() {
    for ok_val in ["NO", "no", "false", "0", "", "$(inherited)"] {
        let issues = link_setting_issues(&settings(&[("GENERATE_PROFILING_CODE", ok_val)]));
        assert!(
            issues.is_empty(),
            "GENERATE_PROFILING_CODE={ok_val:?} must have no product effect, got {issues:?}"
        );
    }
    assert!(link_setting_issues(&settings(&[])).is_empty());

    for (bad_val, expected_reported) in [
        ("YES", "YES"),
        ("yes", "YES"),
        ("1", "YES"),
        ("true", "YES"),
        ("$(PROF)", "$(PROF)"),
        ("MAYBE", "MAYBE"),
    ] {
        let issues = link_setting_issues(&settings(&[("GENERATE_PROFILING_CODE", bad_val)]));
        assert_eq!(
            issues,
            vec![(
                "GENERATE_PROFILING_CODE".to_string(),
                expected_reported.to_string()
            )],
            "GENERATE_PROFILING_CODE={bad_val:?} must fail closed"
        );
    }
}
