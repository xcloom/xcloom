use super::*;
use crate::direct_macos::clang_compile::compute_c_file_cache_key;
use crate::direct_macos::perfile_cas::compute_c_perfile_base_key;

fn minimal_target(settings: &[(&str, &str)]) -> ResolvedPbxTarget {
    let mut build_settings = BTreeMap::new();
    for (k, v) in settings {
        build_settings.insert((*k).to_string(), (*v).to_string());
    }
    ResolvedPbxTarget {
        id: "T1".into(),
        name: "Demo".into(),
        product_name: "Demo".into(),
        module_name: "Demo".into(),
        product_type: "com.apple.product-type.framework".into(),
        bundle_id: "io.xcloom.demo".into(),
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        deployment_target: "17.0".into(),
        explicit_deployment_target: Some("17.0".into()),
        infoplist_file: None,
        info_plist_properties: plist::Dictionary::new(),
        generate_infoplist: true,
        code_sign_entitlements: None,
        inline_entitlements: None,
        bridging_header: None,
        public_headers: Vec::new(),
        private_headers: Vec::new(),
        project_headers: Vec::new(),
        prefix_header: None,
        modulemap_file: None,
        sources: Vec::new(),
        header_search_dirs: Vec::new(),
        resources: Vec::new(),
        interface_builder_files: Vec::new(),
        metal_sources: Vec::new(),
        icon_bundles: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        intent_definitions: Vec::new(),
        ml_models: Vec::new(),
        scn_assets: Vec::new(),
        sprite_atlases: Vec::new(),
        build_rules: Vec::new(),
        extra_build_rule_inputs: Vec::new(),
        copy_files: Vec::new(),
        legacy_target: None,
        shell_script_phases: Vec::new(),
        xcframeworks: Vec::new(),
        system_frameworks: Vec::new(),
        weak_system_frameworks: Vec::new(),
        system_libraries: Vec::new(),
        dependency_target_ids: Vec::new(),
        dep_embed_subdirs: Default::default(),
        dep_keep_headers: Default::default(),
        swift_package_products: Vec::new(),
        embedded_spm_products: Vec::new(),
        embedded_xcframeworks: Vec::new(),
        build_settings,
        settings_diagnostics: Vec::new(),
    }
}

#[test]
fn objcpp_and_c_flags_respect_standards_stdlib_exceptions_rtti_arc_modules_and_isolation() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let mc = root.join("mc");
    let mm_path = root.join("Foo.mm");
    let c_path = root.join("Bar.c");
    let hdr_fps = CTargetHeaderFingerprints {
        with_pch: [1u8; 32],
        without_pch: [2u8; 32],
    };

    // 1. `compiler-default` must NEVER emit `-std=compiler-default`, while `libc++`,
    //    `-fno-exceptions`, `-fno-rtti`, `ENABLE_NS_ASSERTIONS=NO`, and explicit
    //    `OTHER_CPLUSPLUSFLAGS` isolation from C-only `OTHER_CFLAGS` all apply cleanly.
    let tgt_default = minimal_target(&[
        ("CLANG_CXX_LANGUAGE_STANDARD", "compiler-default"),
        ("CLANG_CXX_LIBRARY", "libc++"),
        ("GCC_ENABLE_CPP_EXCEPTIONS", "NO"),
        ("GCC_ENABLE_CPP_RTTI", "NO"),
        ("ENABLE_NS_ASSERTIONS", "NO"),
        ("OTHER_CFLAGS", "-std=gnu99 -DC_ONLY=1"),
        ("OTHER_CPLUSPLUSFLAGS", "-DCXX_ONLY=1"),
    ]);
    let mm_src = PbxSourceFile {
        path: mm_path.clone(),
        language: SourceLanguage::ObjCpp,
        compiler_flags: vec!["-fno-objc-arc".into(), "-fno-modules".into()],
    };
    let (flags, unhashed, _) = build_c_source_compile_args(&CSourceCompileArgsSpec {
        target: &tgt_default,
        src: &mm_src,
        triple: "arm64-apple-ios17.0-simulator",
        sdk_path: Path::new("/SDK"),
        developer_dir: None,
        is_debug: false,
        is_appex: false,
        emit_debug_info: true,
        source_root: root,
        shared_module_cache: &mc,
        generated_hdr_dir: None,
        effective_header_dirs: &[],
        framework_dirs: &[],
        dep_modulemaps: &[],
        own_framework_module_name: Some("Demo"),
        extra_c_defs: &[],
        extra_cflags: &["-std=gnu99".into(), "-DC_ONLY=1".into()],
        extra_cxxflags: &["-DCXX_ONLY=1".into()],
        xcf_clang_flags: &[],
        extra_pre_flags: &[],
        hdr_fps: &hdr_fps,
    });
    assert!(flags.contains(&"-O2".to_string()));
    assert!(!flags.iter().any(|f| f.starts_with("-std=")), "{flags:?}");
    assert!(flags.contains(&"-stdlib=libc++".to_string()));
    assert!(flags.contains(&"-fno-exceptions".to_string()));
    assert!(flags.contains(&"-fno-rtti".to_string()));
    assert!(flags.contains(&"-DNS_BLOCK_ASSERTIONS=1".to_string()));
    assert!(flags.contains(&"-DCXX_ONLY=1".to_string()));
    assert!(!flags.contains(&"-DC_ONLY=1".to_string()), "{flags:?}");
    assert!(!flags.contains(&"-fobjc-arc".to_string()), "{flags:?}");
    assert!(!flags.contains(&"-fmodules".to_string()), "{flags:?}");
    assert!(
        !unhashed
            .iter()
            .any(|f| f.starts_with("-fmodules-cache-path=")),
        "{unhashed:?}"
    );

    // 2. `gnucxx20` / `gnu11` normalization, `-fcxx-modules`, and `-fobjc-weak` when ARC=NO.
    let tgt_std = minimal_target(&[
        ("CLANG_CXX_LANGUAGE_STANDARD", "gnucxx20"),
        ("GCC_C_LANGUAGE_STANDARD", "gnu11"),
        ("CLANG_ENABLE_OBJC_ARC", "NO"),
        ("CLANG_ENABLE_OBJC_WEAK", "YES"),
        ("CLANG_ENABLE_CXX_MODULES", "YES"),
    ]);
    let mm_plain = PbxSourceFile {
        path: mm_path,
        language: SourceLanguage::ObjCpp,
        compiler_flags: Vec::new(),
    };
    let (mm_flags, _, _) = build_c_source_compile_args(&CSourceCompileArgsSpec {
        target: &tgt_std,
        src: &mm_plain,
        triple: "arm64-apple-ios17.0-simulator",
        sdk_path: Path::new("/SDK"),
        developer_dir: None,
        is_debug: true,
        is_appex: false,
        emit_debug_info: true,
        source_root: root,
        shared_module_cache: &mc,
        generated_hdr_dir: None,
        effective_header_dirs: &[],
        framework_dirs: &[],
        dep_modulemaps: &[],
        own_framework_module_name: None,
        extra_c_defs: &[],
        extra_cflags: &["-DSHARED_FALLBACK=1".into()],
        extra_cxxflags: &[],
        xcf_clang_flags: &[],
        extra_pre_flags: &[],
        hdr_fps: &hdr_fps,
    });
    assert!(mm_flags.contains(&"-O0".to_string()));
    assert!(mm_flags.contains(&"-std=gnu++20".to_string()));
    assert!(mm_flags.contains(&"-fobjc-weak".to_string()));
    assert!(mm_flags.contains(&"-fcxx-modules".to_string()));
    // When `OTHER_CPLUSPLUSFLAGS` is unset, Xcode defaults it to `$(OTHER_CFLAGS)`.
    assert!(mm_flags.contains(&"-DSHARED_FALLBACK=1".to_string()));

    let c_src = PbxSourceFile {
        path: c_path,
        language: SourceLanguage::C,
        compiler_flags: Vec::new(),
    };
    let (c_flags, _, _) = build_c_source_compile_args(&CSourceCompileArgsSpec {
        target: &tgt_std,
        src: &c_src,
        triple: "arm64-apple-ios17.0-simulator",
        sdk_path: Path::new("/SDK"),
        developer_dir: None,
        is_debug: true,
        is_appex: false,
        emit_debug_info: true,
        source_root: root,
        shared_module_cache: &mc,
        generated_hdr_dir: None,
        effective_header_dirs: &[],
        framework_dirs: &[],
        dep_modulemaps: &[],
        own_framework_module_name: None,
        extra_c_defs: &[],
        extra_cflags: &[],
        extra_cxxflags: &[],
        xcf_clang_flags: &[],
        extra_pre_flags: &[],
        hdr_fps: &hdr_fps,
    });
    assert!(c_flags.contains(&"-std=gnu11".to_string()));
    assert!(!c_flags.contains(&"-fmodules".to_string()));
}

#[test]
fn clang_modules_autolink_no_emits_fno_autolink_and_isolates_cache_keys() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let mc = root.join("mc");
    let hdr_fps = CTargetHeaderFingerprints {
        with_pch: [3u8; 32],
        without_pch: [4u8; 32],
    };

    let make_args = |tgt: &ResolvedPbxTarget, src: &PbxSourceFile| {
        build_c_source_compile_args(&CSourceCompileArgsSpec {
            target: tgt,
            src,
            triple: "arm64-apple-ios17.0-simulator",
            sdk_path: Path::new("/SDK"),
            developer_dir: None,
            is_debug: true,
            is_appex: false,
            emit_debug_info: true,
            source_root: root,
            shared_module_cache: &mc,
            generated_hdr_dir: None,
            effective_header_dirs: &[],
            framework_dirs: &[],
            dep_modulemaps: &[],
            own_framework_module_name: None,
            extra_c_defs: &[],
            extra_cflags: &[],
            extra_cxxflags: &[],
            xcf_clang_flags: &[],
            extra_pre_flags: &[],
            hdr_fps: &hdr_fps,
        })
    };

    let tgt_no_autolink = minimal_target(&[
        ("CLANG_ENABLE_MODULES", "YES"),
        ("CLANG_MODULES_AUTOLINK", "NO"),
    ]);
    let tgt_yes_autolink = minimal_target(&[
        ("CLANG_ENABLE_MODULES", "YES"),
        ("CLANG_MODULES_AUTOLINK", "YES"),
    ]);
    let tgt_no_modules = minimal_target(&[
        ("CLANG_ENABLE_MODULES", "NO"),
        ("CLANG_MODULES_AUTOLINK", "NO"),
    ]);

    // Emitted on C, ObjC, C++, ObjC++ when CLANG_ENABLE_MODULES=YES and AUTOLINK=NO.
    for (file, lang) in [
        ("a.c", SourceLanguage::C),
        ("b.m", SourceLanguage::ObjC),
        ("c.cpp", SourceLanguage::Cpp),
        ("d.mm", SourceLanguage::ObjCpp),
    ] {
        let src = PbxSourceFile {
            path: root.join(file),
            language: lang,
            compiler_flags: Vec::new(),
        };
        let (flags_no, _, _) = make_args(&tgt_no_autolink, &src);
        let (flags_yes, _, _) = make_args(&tgt_yes_autolink, &src);
        let (flags_mod_off, _, _) = make_args(&tgt_no_modules, &src);
        assert!(
            flags_no.contains(&"-fno-autolink".to_string()),
            "expected -fno-autolink for {file}: {flags_no:?}"
        );
        assert!(
            !flags_yes.contains(&"-fno-autolink".to_string()),
            "unexpected -fno-autolink when YES for {file}: {flags_yes:?}"
        );
        assert!(
            !flags_mod_off.contains(&"-fno-autolink".to_string()),
            "unexpected -fno-autolink when CLANG_ENABLE_MODULES=NO for {file}: {flags_mod_off:?}"
        );
    }

    // Per-file `-fno-modules` suppresses `-fmodules` on that translation unit, while
    // `CLANG_MODULES_AUTOLINK = NO` still follows the build-setting `Condition =
    // "$(CLANG_ENABLE_MODULES)"` from `Clang.xcspec` (matching Xcode's shared `-common-args`).
    let src_no_mod_flag = PbxSourceFile {
        path: root.join("e.m"),
        language: SourceLanguage::ObjC,
        compiler_flags: vec!["-fno-modules".into()],
    };
    let (flags_per_file_off, _, _) = make_args(&tgt_no_autolink, &src_no_mod_flag);
    assert!(
        !flags_per_file_off.contains(&"-fmodules".to_string()),
        "per-file -fno-modules must suppress -fmodules: {flags_per_file_off:?}"
    );
    assert!(
        flags_per_file_off.contains(&"-fno-autolink".to_string()),
        "CLANG_ENABLE_MODULES=YES + CLANG_MODULES_AUTOLINK=NO still emits -fno-autolink per Clang.xcspec Condition: {flags_per_file_off:?}"
    );

    // Assembly files never receive -fno-autolink.
    let asm_src = PbxSourceFile {
        path: root.join("f.S"),
        language: SourceLanguage::Assembly,
        compiler_flags: Vec::new(),
    };
    let (asm_flags, _, _) = make_args(&tgt_no_autolink, &asm_src);
    assert!(!asm_flags.contains(&"-fno-autolink".to_string()));

    // Both direct and perfile-base CAS keys differ between AUTOLINK=YES and AUTOLINK=NO.
    let b_path = root.join("b.m");
    std::fs::write(&b_path, "@import Foundation;\n").unwrap();
    let m_src = PbxSourceFile {
        path: b_path.clone(),
        language: SourceLanguage::ObjC,
        compiler_flags: Vec::new(),
    };
    let (flags_no, unhashed_no, _) = make_args(&tgt_no_autolink, &m_src);
    let (flags_yes, unhashed_yes, _) = make_args(&tgt_yes_autolink, &m_src);
    let k_no = compute_c_file_cache_key(
        &b_path,
        root,
        &flags_no,
        &[9u8; 32],
        &hdr_fps.without_pch,
        None,
    )
    .unwrap();
    let k_yes = compute_c_file_cache_key(
        &b_path,
        root,
        &flags_yes,
        &[9u8; 32],
        &hdr_fps.without_pch,
        None,
    )
    .unwrap();
    assert_ne!(k_no, k_yes, "C file CAS key must distinguish -fno-autolink");

    let sc = StatHashCache::in_memory();
    let bk_no = compute_c_perfile_base_key(
        &b_path,
        root,
        None,
        None,
        &flags_no,
        &unhashed_no,
        &[9u8; 32],
        &sc,
        None,
    )
    .unwrap();
    let bk_yes = compute_c_perfile_base_key(
        &b_path,
        root,
        None,
        None,
        &flags_yes,
        &unhashed_yes,
        &[9u8; 32],
        &sc,
        None,
    )
    .unwrap();
    assert_ne!(
        bk_no, bk_yes,
        "perfile base CAS key must distinguish -fno-autolink"
    );
}

#[test]
fn target_clang_enable_modules_honors_xcode_boolean_values() {
    for disabled in [
        "NO",
        "no",
        "0",
        "false",
        "FALSE",
        " false ",
        "$(inherited) 0",
    ] {
        let t = minimal_target(&[("CLANG_ENABLE_MODULES", disabled)]);
        assert!(
            !target_clang_enable_modules(&t),
            "CLANG_ENABLE_MODULES={disabled:?} must disable Clang modules"
        );
    }
    for enabled in ["YES", "yes", "1", "true", "TRUE", " 1 ", "$(inherited) YES"] {
        let t = minimal_target(&[("CLANG_ENABLE_MODULES", enabled)]);
        assert!(
            target_clang_enable_modules(&t),
            "CLANG_ENABLE_MODULES={enabled:?} must enable Clang modules"
        );
    }
    assert!(
        target_clang_enable_modules(&minimal_target(&[])),
        "unset CLANG_ENABLE_MODULES must default to enabled"
    );
    for invalid in ["MAYBE", "2", "$(FOO)", "$(inherited) MAYBE"] {
        let t = minimal_target(&[("CLANG_ENABLE_MODULES", invalid)]);
        let issues = module_boolean_setting_issues(&t);
        assert!(
            issues
                .iter()
                .any(|(k, _)| k == "CLANG_ENABLE_MODULES"),
            "module_boolean_setting_issues must fail closed on CLANG_ENABLE_MODULES={invalid:?}: {issues:?}"
        );
    }
}

#[test]
fn always_search_user_paths_no_emits_iquote_for_implicit_project_headers_and_user_paths() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let explicit_dir = root.join("explicit_inc");
    let vendor_shim_dir = root.join("vendor/std");
    let user_hdr_dir = root.join("user_inc");
    let external_spm_dir = root.join("spm_dep_inc");
    fs::create_dir_all(&explicit_dir).unwrap();
    fs::create_dir_all(&vendor_shim_dir).unwrap();
    fs::create_dir_all(&user_hdr_dir).unwrap();
    fs::create_dir_all(&external_spm_dir).unwrap();
    let c_file = root.join("a.c");
    fs::write(&c_file, "int f(void) { return 0; }\n").unwrap();

    let mut t = minimal_target(&[
        ("ALWAYS_SEARCH_USER_PATHS", "NO"),
        ("HEADER_SEARCH_PATHS", "$(PROJECT_DIR)/explicit_inc"),
        ("USER_HEADER_SEARCH_PATHS", "$(PROJECT_DIR)/user_inc"),
        ("PROJECT_DIR", &root.display().to_string()),
    ]);
    t.header_search_dirs = vec![
        vendor_shim_dir.clone(),
        explicit_dir.clone(),
        user_hdr_dir.clone(),
    ];
    let effective = vec![
        vendor_shim_dir.clone(),
        explicit_dir.clone(),
        user_hdr_dir.clone(),
        external_spm_dir.clone(),
    ];
    let src = PbxSourceFile {
        path: c_file,
        language: SourceLanguage::C,
        compiler_flags: Vec::new(),
    };
    let hdr_fps = CTargetHeaderFingerprints {
        with_pch: [0u8; 32],
        without_pch: [0u8; 32],
    };
    let mc = root.join("mc");
    let (flags, _, _) = build_c_source_compile_args(&CSourceCompileArgsSpec {
        target: &t,
        src: &src,
        triple: "arm64-apple-ios17.0-simulator",
        sdk_path: Path::new("/SDK"),
        developer_dir: None,
        is_debug: true,
        is_appex: false,
        emit_debug_info: false,
        source_root: root,
        shared_module_cache: &mc,
        generated_hdr_dir: None,
        effective_header_dirs: &effective,
        framework_dirs: &[],
        dep_modulemaps: &[],
        own_framework_module_name: None,
        extra_c_defs: &[],
        extra_cflags: &[],
        extra_cxxflags: &[],
        xcf_clang_flags: &[],
        extra_pre_flags: &[],
        hdr_fps: &hdr_fps,
    });
    let has_pair = |flag: &str, dir: &Path| {
        flags
            .windows(2)
            .any(|w| w[0] == flag && w[1] == dir.display().to_string())
    };
    assert!(
        has_pair("-I", &explicit_dir),
        "HEADER_SEARCH_PATHS must use -I: {flags:?}"
    );
    assert!(
        has_pair("-I", &external_spm_dir),
        "external/SPM dep dirs must use -I: {flags:?}"
    );
    assert!(
        has_pair("-iquote", &vendor_shim_dir) && !has_pair("-I", &vendor_shim_dir),
        "implicit project_header_dirs must use -iquote (never -I) when ALWAYS_SEARCH_USER_PATHS=NO: {flags:?}"
    );
    assert!(
        has_pair("-iquote", &user_hdr_dir) && !has_pair("-I", &user_hdr_dir),
        "USER_HEADER_SEARCH_PATHS must use -iquote when ALWAYS_SEARCH_USER_PATHS=NO: {flags:?}"
    );

    // When ALWAYS_SEARCH_USER_PATHS=YES, legacy mode keeps all dirs on -I.
    t.build_settings
        .insert("ALWAYS_SEARCH_USER_PATHS".into(), "YES".into());
    let (flags_yes, _, _) = build_c_source_compile_args(&CSourceCompileArgsSpec {
        target: &t,
        src: &src,
        triple: "arm64-apple-ios17.0-simulator",
        sdk_path: Path::new("/SDK"),
        developer_dir: None,
        is_debug: true,
        is_appex: false,
        emit_debug_info: false,
        source_root: root,
        shared_module_cache: &mc,
        generated_hdr_dir: None,
        effective_header_dirs: &effective,
        framework_dirs: &[],
        dep_modulemaps: &[],
        own_framework_module_name: None,
        extra_c_defs: &[],
        extra_cflags: &[],
        extra_cxxflags: &[],
        xcf_clang_flags: &[],
        extra_pre_flags: &[],
        hdr_fps: &hdr_fps,
    });
    assert!(
        !flags_yes.iter().any(|f| f == "-iquote"),
        "ALWAYS_SEARCH_USER_PATHS=YES must keep all dirs on -I: {flags_yes:?}"
    );
    assert!(flags_yes
        .windows(2)
        .any(|w| w[0] == "-I" && w[1] == user_hdr_dir.display().to_string()));
}
