//! Golden `argv`/`env` invariance tests for live production `action_plan` builders,
//! explicit-module Swift argv rewriting tests, `CasCounters` truncation tests, and
//! `SwiftSourceInput` / `SwiftSourceReader` tests.

use super::action_plan::{
    build_clang_action_breakdown, build_clang_flags_pure, build_clang_single_file_argv_pure,
    build_hot_frontend_common_args_pure, build_link_action_breakdown, build_link_clang_args_pure,
    build_link_flags_and_key_flags_pure, build_spm_swift_common_args_pure,
    build_swift_action_breakdown, build_swift_driver_invocation_pure,
    build_swift_frontend_emit_module_args_pure, build_xcode_swift_base_flags_pure,
    compute_clang_cache_key_pure, lower_swiftc_args_to_frontend_args,
    lower_swiftc_to_frontend_common, normalize_breakdown_arg, plan_dynamic_swift_argv_for_prepared,
    ClangBreakdownSpec, ClangCacheKeyInput, ClangFlagsSpec, HotFrontendCommonArgsSpec,
    LinkBreakdownSpec, LinkClangArgsSpec, LinkDepFact, LinkFlagsSpec, NormalizationRootPaths,
    NormalizationRoots, SpmDepSearchInput, SpmLinkFact, SpmSwiftCommonFlagsSpec,
    SwiftBreakdownSpec, SwiftDriverInvocationSpec, SwiftDriverMode, SwiftEmitModuleArgSpec,
    XcodeSwiftBaseFlagsSpec,
};
use super::objc_fw::{CSourceCompileArgsSpec, CTargetHeaderFingerprints};
use super::toolchain::LlvmLtoMode;
use super::*;
use crate::pbxproj_build::{PbxSourceFile, ResolvedPbxTarget, SourceLanguage};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use xcloom_core::config::ApplePlatform;

fn recorded_toolchain_facts() -> ToolchainFacts {
    ToolchainFacts {
        platform: ApplePlatform::IosSimulator,
        sdk_target: xcloom_core::config::SdkTarget::from_platform(ApplePlatform::IosSimulator),
        developer_dir: PathBuf::from("/Applications/Xcode.app/Contents/Developer"),
        sdk_path: PathBuf::from(
            "/Applications/Xcode.app/Contents/Developer/Platforms/iPhoneSimulator.platform/Developer/SDKs/iPhoneSimulator18.2.sdk",
        ),
        sdk_version: "18.2".to_string(),
        toolchain_usr_dir: PathBuf::from(
            "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr",
        ),
        platform_dev_dir: PathBuf::from(
            "/Applications/Xcode.app/Contents/Developer/Platforms/iPhoneSimulator.platform/Developer",
        ),
        swift_version: "Apple Swift version 6.2".to_string(),
        clang_version: "Apple clang version 17.0.0".to_string(),
        tc_domain: [0xA5u8; 32],
        swift_concurrency_min_target: Some("15.0.0".to_string()),
        frontend_plugin_args: vec![
            "-plugin-path".to_string(),
            "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/lib/swift/host/plugins".to_string(),
        ],
        session_file: Some(PathBuf::from("/shared/modcache/Session.modulevalidation")),
        has_swift_frontend: true,
        has_tc_swift_plat_lib: true,
        has_plat_private_frameworks: true,
        has_plat_usr_lib: true,
        has_xctest_swift_support: true,
        has_swift_testing_framework: true,
        testing_swift_flags: vec![
            "-F".to_string(),
            "/Applications/Xcode.app/Contents/Developer/Platforms/iPhoneSimulator.platform/Developer/Library/Frameworks".to_string(),
        ],
        test_framework_search_dirs: vec![PathBuf::from(
            "/Applications/Xcode.app/Contents/Developer/Platforms/iPhoneSimulator.platform/Developer/Library/Frameworks",
        )],
    }
}

fn minimal_pbx_target(
    name: &str,
    product_type: &str,
    settings: &[(&str, &str)],
) -> ResolvedPbxTarget {
    let mut build_settings = BTreeMap::new();
    for (k, v) in settings {
        build_settings.insert((*k).to_string(), (*v).to_string());
    }
    ResolvedPbxTarget {
        id: format!("T_{name}"),
        name: name.to_string(),
        product_name: name.to_string(),
        module_name: name.to_string(),
        bundle_id: format!("com.example.{name}"),
        product_type: product_type.to_string(),
        deployment_target: "17.0".to_string(),
        explicit_deployment_target: None,
        marketing_version: "1.0".to_string(),
        current_project_version: "1".to_string(),
        infoplist_file: None,
        info_plist_properties: plist::Dictionary::new(),
        generate_infoplist: true,
        code_sign_entitlements: None,
        inline_entitlements: None,
        bridging_header: None,
        prefix_header: None,
        modulemap_file: None,
        public_headers: Vec::new(),
        private_headers: Vec::new(),
        project_headers: Vec::new(),
        build_settings,
        sources: Vec::new(),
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
        header_search_dirs: Vec::new(),
        system_frameworks: Vec::new(),
        weak_system_frameworks: Vec::new(),
        system_libraries: Vec::new(),
        xcframeworks: Vec::new(),
        dependency_target_ids: Vec::new(),
        dep_embed_subdirs: BTreeMap::new(),
        dep_keep_headers: Vec::new(),
        swift_package_products: Vec::new(),
        embedded_spm_products: Vec::new(),
        embedded_xcframeworks: Vec::new(),
        shell_script_phases: Vec::new(),
        settings_diagnostics: Vec::new(),
    }
}

fn svec(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn golden_swift_xcode_wmo_perfile_and_two_pass_argv_and_env_invariance() {
    let tc = recorded_toolchain_facts();
    let mut settings = BTreeMap::new();
    settings.insert("SWIFT_VERSION".to_string(), "5.0".to_string());
    settings.insert(
        "SWIFT_ENFORCE_EXCLUSIVE_ACCESS".to_string(),
        "checked".to_string(),
    );
    settings.insert(
        "SWIFT_ACTIVE_COMPILATION_CONDITIONS".to_string(),
        "DEBUG $(inherited) -DFEATURE_A".to_string(),
    );
    settings.insert("SWIFT_OBJC_INTEROP_MODE".to_string(), "objcxx".to_string());

    let filtered_other_sf = svec(&["-Xfrontend", "-enable-implicit-dynamic"]);
    let extra_c_defs = svec(&["-DFOO=1"]);
    let got_base = build_xcode_swift_base_flags_pure(&XcodeSwiftBaseFlagsSpec {
        triple: "arm64-apple-ios17.0-simulator",
        sdk_path: &tc.sdk_path,
        developer_dir: None,
        module_name: "DemoApp",
        build_settings: &settings,
        opt_flag: "-Onone",
        llvm_lto: LlvmLtoMode::Off,
        emit_debug_info: true,
        enable_testing: true,
        app_ext_api_only: false,
        is_unit_test: false,
        is_lib: false,
        has_main_swift: false,
        testing_swift_flags: &[],
        filtered_other_swift_flags: &filtered_other_sf,
        extra_c_defs: &extra_c_defs,
        xcf_swiftc_flags: &[],
        host_plugin_flags: &[],
        macro_plugin_flags: &[],
    });

    let expected_base = vec![
        "-target".to_string(),
        "arm64-apple-ios17.0-simulator".to_string(),
        "-sdk".to_string(),
        tc.sdk_path.display().to_string(),
        "-module-name".to_string(),
        "DemoApp".to_string(),
        "-Onone".to_string(),
        "-enforce-exclusivity=checked".to_string(),
        "-g".to_string(),
        "-enable-testing".to_string(),
        "-parse-as-library".to_string(),
        "-swift-version".to_string(),
        "5".to_string(),
        "-cxx-interoperability-mode=default".to_string(),
        "-enable-bare-slash-regex".to_string(),
        "-DDEBUG".to_string(),
        "-DFEATURE_A".to_string(),
        "-Xfrontend".to_string(),
        "-enable-implicit-dynamic".to_string(),
        "-Xcc".to_string(),
        "-DFOO=1".to_string(),
    ];
    assert_eq!(got_base, expected_base);

    let input_args = svec(&["App.swift", "Model.swift"]);
    let header_and_bridge_args = svec(&["-I", "../.wt/Include"]);
    let dep_search_args = svec(&["-I", "/cache/inc-deps/abc"]);
    let shared_mc = Path::new("/shared/modcache");
    let source_root = Path::new("/src");
    let index_store = Path::new("/work/IndexStore");

    // 1. Multi-file WMO driver invocation (live `build_swift_driver_invocation_pure`)
    let wmo_argv = build_swift_driver_invocation_pure(&SwiftDriverInvocationSpec {
        base_flags: &got_base,
        file_compilation_dir: source_root,
        emit_debug_info: true,
        appintents_protocols_arg: None,
        shared_module_cache: shared_mc,
        session_file: tc.session_file.as_deref(),
        jobs: 4,
        header_and_bridge_args: &header_and_bridge_args,
        dep_search_args: &dep_search_args,
        emit_module_path_arg: Some("../swiftmod/DemoApp.swiftmodule"),
        emit_interface_stem: None,
        emit_objc_header_path_arg: Some("../gen/DemoApp-Swift.h"),
        mode: &SwiftDriverMode::MultiFileWmo {
            threads: 2,
            ofm_arg: "../ofm.json".to_string(),
        },
        input_args: &input_args,
        index_store_path: Some(index_store),
    });
    let mut expected_wmo_argv = vec!["-c".to_string()];
    expected_wmo_argv.extend(expected_base.iter().cloned());
    expected_wmo_argv.extend(svec(&[
        "-file-compilation-dir",
        "/src",
        "-Xfrontend",
        "-dwarf-version=5",
        "-module-cache-path",
        "/shared/modcache",
        "-Xfrontend",
        "-validate-clang-modules-once",
        "-Xfrontend",
        "-clang-build-session-file",
        "-Xfrontend",
        "/shared/modcache/Session.modulevalidation",
        "-j",
        "4",
        "-I",
        "../.wt/Include",
        "-I",
        "/cache/inc-deps/abc",
        "-emit-module",
        "-emit-module-path",
        "../swiftmod/DemoApp.swiftmodule",
        "-emit-objc-header",
        "-emit-objc-header-path",
        "../gen/DemoApp-Swift.h",
        "-whole-module-optimization",
        "-num-threads",
        "2",
        "-output-file-map",
        "../ofm.json",
        "App.swift",
        "Model.swift",
        "-index-store-path",
        "/work/IndexStore",
    ]));
    assert_eq!(wmo_argv, expected_wmo_argv);

    // 2. Per-file incremental driver invocation
    let inc_argv = build_swift_driver_invocation_pure(&SwiftDriverInvocationSpec {
        base_flags: &got_base,
        file_compilation_dir: source_root,
        emit_debug_info: true,
        appintents_protocols_arg: None,
        shared_module_cache: shared_mc,
        session_file: tc.session_file.as_deref(),
        jobs: 4,
        header_and_bridge_args: &header_and_bridge_args,
        dep_search_args: &dep_search_args,
        emit_module_path_arg: Some("../swiftmod/DemoApp.swiftmodule"),
        emit_interface_stem: None,
        emit_objc_header_path_arg: Some("../gen/DemoApp-Swift.h"),
        mode: &SwiftDriverMode::Incremental {
            ofm_arg: "../ofm.json".to_string(),
        },
        input_args: &input_args,
        index_store_path: Some(index_store),
    });
    let tail_pos = inc_argv
        .iter()
        .position(|a| a == "-incremental")
        .expect("-incremental present");
    assert_eq!(
        &inc_argv[tail_pos..],
        &svec(&[
            "-incremental",
            "-enable-batch-mode",
            "-driver-batch-size-limit",
            "2",
            "-output-file-map",
            "../ofm.json",
            "App.swift",
            "Model.swift",
            "-index-store-path",
            "/work/IndexStore",
        ])[..]
    );

    // 3. Two-pass `swift-frontend -emit-module` invocation (canonical lowering unwraps `-Xfrontend`)
    let mut driver_common = got_base.clone();
    driver_common.extend(svec(&[
        "-file-compilation-dir",
        "/src",
        "-module-cache-path",
        "/shared/modcache",
    ]));
    driver_common.extend(header_and_bridge_args);
    driver_common.extend(dep_search_args);
    let fe_common = lower_swiftc_to_frontend_common(
        &driver_common,
        tc.sdk_target,
        &tc.sdk_version,
        true,
        tc.session_file.as_deref(),
        &tc.frontend_plugin_args,
    );
    let tp_argv = build_swift_frontend_emit_module_args_pure(&SwiftEmitModuleArgSpec {
        mod_dst: Path::new("/work/swift-inc/swiftmod/DemoApp.swiftmodule"),
        abi_dst: Some(Path::new("/work/swift-inc/swiftmod/DemoApp.abi.json")),
        objc_header_arg: Some("../gen/DemoApp-Swift.h"),
        force_enable_testing: false,
        objc_header_before_skip_bodies: false,
        fe_common: &fe_common,
        input_args: &input_args,
    });
    assert_eq!(tp_argv[0], "-frontend");
    assert_eq!(tp_argv[1], "-emit-module");
    assert!(
        !tp_argv.iter().any(|a| a == "-Xfrontend"),
        "canonical lowering must unwrap -Xfrontend: {tp_argv:?}"
    );
    assert!(
        tp_argv.iter().any(|a| a == "-enable-implicit-dynamic"),
        "unwrapped -enable-implicit-dynamic must remain: {tp_argv:?}"
    );
    assert!(
        tp_argv
            .windows(2)
            .any(|w| w[0] == "-target-sdk-version" && w[1] == "18.2"),
        "canonical SDK args must be appended: {tp_argv:?}"
    );
    assert_eq!(
        &tp_argv[tp_argv.len() - 2..],
        &["App.swift".to_string(), "Model.swift".to_string()]
    );
}

#[test]
fn golden_swift_spm_wmo_argv_and_lowering_invariance() {
    let tc = recorded_toolchain_facts();
    let swift_flags = svec(&["-DEXTRA"]);
    let hdr_dirs = vec![PathBuf::from("/pkg/Sources/CHelper/include")];
    let swift_xcc_flags = svec(&["-I/pkg/Sources/CHelper/include", "-DFROM_XCC=1"]);
    let dep_entries = vec![
        SpmDepSearchInput {
            swiftmodule_dir: Some(Path::new("/work/spm/DepA/swiftmod")),
            modulemap_path: Some(Path::new("/pkg/Sources/CHelper/include/module.modulemap")),
        },
        SpmDepSearchInput {
            swiftmodule_dir: Some(Path::new("/work/spm/DepB/swiftmod")),
            modulemap_path: Some(Path::new("/work/spm/DepB/objc/module.modulemap")),
        },
    ];
    let common = build_spm_swift_common_args_pure(&SpmSwiftCommonFlagsSpec {
        triple: "arm64-apple-ios17.0-simulator",
        sdk_path: &tc.sdk_path,
        module_name: "CoreKit",
        swift_language_mode: "5",
        is_executable_with_main_swift: false,
        swift_opt_flag: "-Onone",
        shared_module_cache: Path::new("/shared/modcache"),
        swift_lto: LlvmLtoMode::Off,
        package_access: true,
        package_c99: "core_pkg",
        is_debug: true,
        enable_spm_testing: true,
        enable_spm_hot_ready: true,
        has_resource_bundle: false,
        swift_flags: &swift_flags,
        hdr_dirs: &hdr_dirs,
        swift_xcc_flags: &swift_xcc_flags,
        xcf_swiftc_flags: &[],
        host_plugin_flags: &[],
        macro_plugin_flags: &[],
        uses_testing_frameworks: false,
        testing_swift_flags: &[],
        dep_search_entries: &dep_entries,
    });
    // Exact full-argv characterization matching `df49f1cd` `spm_target/swift_wmo.rs`:
    // duplicate `-I/pkg/Sources/CHelper/include` emitted once, and `-I <sm>` +
    // `-Xcc -fmodule-map-file=<mm>` interleaved per dependency in exact order.
    let expected_common = vec![
        "-target".to_string(),
        "arm64-apple-ios17.0-simulator".to_string(),
        "-sdk".to_string(),
        tc.sdk_path.display().to_string(),
        "-module-name".to_string(),
        "CoreKit".to_string(),
        "-swift-version".to_string(),
        "5".to_string(),
        "-parse-as-library".to_string(),
        "-Onone".to_string(),
        "-module-cache-path".to_string(),
        "/shared/modcache".to_string(),
        "-package-name".to_string(),
        "core_pkg".to_string(),
        "-g".to_string(),
        "-DDEBUG".to_string(),
        "-enable-testing".to_string(),
        "-Xfrontend".to_string(),
        "-enable-implicit-dynamic".to_string(),
        "-DSWIFT_PACKAGE".to_string(),
        "-DSWIFT_MODULE_RESOURCE_BUNDLE_UNAVAILABLE".to_string(),
        "-DEXTRA".to_string(),
        "-I".to_string(),
        "/pkg/Sources/CHelper/include".to_string(),
        "-Xcc".to_string(),
        "-I/pkg/Sources/CHelper/include".to_string(),
        "-Xcc".to_string(),
        "-DFROM_XCC=1".to_string(),
        "-I".to_string(),
        "/work/spm/DepA/swiftmod".to_string(),
        "-Xcc".to_string(),
        "-fmodule-map-file=/pkg/Sources/CHelper/include/module.modulemap".to_string(),
        "-I".to_string(),
        "/work/spm/DepB/swiftmod".to_string(),
        "-Xcc".to_string(),
        "-fmodule-map-file=/work/spm/DepB/objc/module.modulemap".to_string(),
        "-Xcc".to_string(),
        "-I/work/spm/DepB/objc".to_string(),
    ];
    assert_eq!(common, expected_common);

    let fe_common = lower_swiftc_to_frontend_common(
        &common,
        tc.sdk_target,
        &tc.sdk_version,
        true,
        tc.session_file.as_deref(),
        &tc.frontend_plugin_args,
    );
    let spm_inputs = svec(&["/pkg/Sources/CoreKit/Core.swift"]);
    let emit_argv = build_swift_frontend_emit_module_args_pure(&SwiftEmitModuleArgSpec {
        mod_dst: Path::new("/work/spm/CoreKit/swiftmod/CoreKit.swiftmodule"),
        abi_dst: Some(Path::new("/work/spm/CoreKit/swiftmod/CoreKit.abi.json")),
        objc_header_arg: Some("/work/spm/CoreKit/objc/CoreKit-Swift.h"),
        force_enable_testing: false,
        objc_header_before_skip_bodies: true,
        fe_common: &fe_common,
        input_args: &spm_inputs,
    });
    // Exact `df49f1cd` SPM emit-module prefix: `-emit-objc-header-path` BEFORE
    // `-experimental-skip-non-inlinable-function-bodies-without-types`.
    assert_eq!(
        &emit_argv[..9],
        &svec(&[
            "-frontend",
            "-emit-module",
            "-o",
            "/work/spm/CoreKit/swiftmod/CoreKit.swiftmodule",
            "-emit-abi-descriptor-path",
            "/work/spm/CoreKit/swiftmod/CoreKit.abi.json",
            "-emit-objc-header-path",
            "/work/spm/CoreKit/objc/CoreKit-Swift.h",
            "-experimental-skip-non-inlinable-function-bodies-without-types",
        ])[..]
    );
    assert!(!emit_argv.iter().any(|a| a == "-Xfrontend"));
    assert!(emit_argv.iter().any(|a| a == "-enable-implicit-dynamic"));
    assert_eq!(
        emit_argv.last().map(String::as_str),
        Some("/pkg/Sources/CoreKit/Core.swift")
    );
}

#[test]
fn golden_swift_hot_patch_argv_parity_with_hot_rs() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let inc_dir = root.join("work/swift-inc");
    let hdr_dir = root.join("src/Include");
    let smod_dir = root.join("work/dep/swiftmod");
    let mm_path = root.join("work/dep/module.modulemap");
    let bh_path = root.join("src/App-Bridging-Header.h");
    let mc_dir = root.join("modcache");
    for d in [&inc_dir, &hdr_dir, &smod_dir, &mc_dir] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(&mm_path, "module Dep {}\n").unwrap();
    fs::write(&bh_path, "// bridge\n").unwrap();

    let dev_dir = PathBuf::from("/nonexistent/Xcode.app/Contents/Developer");
    let base_flags = svec(&[
        "-target",
        "arm64-apple-ios17.0-simulator",
        "-sdk",
        "/SDK",
        "-module-name",
        "DemoApp",
        "-Onone",
        "-g",
        "-Xfrontend",
        "-enable-implicit-dynamic",
    ]);
    let idx = DirectHotIndex {
        version: 2,
        source_root: root.join("src"),
        developer_dir: dev_dir.clone(),
        sdk_path: PathBuf::from("/SDK"),
        sdk_version: "18.2".to_string(),
        default_platform: "ios-simulator".to_string(),
        shared_module_cache: mc_dir.clone(),
        targets: Vec::new(),
        ..DirectHotIndex::default()
    };
    let entry = DirectHotTargetEntry {
        base_flags: base_flags.clone(),
        inc_dir: Some(inc_dir.clone()),
        header_dirs: vec![hdr_dir.clone()],
        bridging_header: Some(bh_path.clone()),
        dep_swiftmodule_dirs: vec![smod_dir.clone()],
        dep_modulemaps: vec![mm_path.clone()],
        ..DirectHotTargetEntry::default()
    };

    let (runtime_fe, _) = super::hot::build_hot_frontend_common_args(
        &entry,
        &idx,
        &dev_dir,
        ApplePlatform::IosSimulator,
        "18.2",
        None,
    )
    .unwrap();
    let bh_fact = FileExistenceFact::new(bh_path, true);
    let hdr_dirs_v = vec![hdr_dir];
    let smod_dirs_v = vec![smod_dir];
    let mm_facts = vec![FileExistenceFact::new(mm_path, true)];
    let pure_fe = build_hot_frontend_common_args_pure(&HotFrontendCommonArgsSpec {
        base_flags: &base_flags,
        platform: ApplePlatform::IosSimulator,
        sdk_version: "18.2",
        session_file: None,
        frontend_plugin_args: &[],
        shared_module_cache: &mc_dir,
        refreshed_smod_dir: None,
        reuse_inc_args: false,
        header_and_bridge_args: &[],
        dep_search_args: &[],
        bridging_header: Some(&bh_fact),
        header_dirs: &hdr_dirs_v,
        dep_swiftmodule_dirs: &smod_dirs_v,
        dep_modulemaps: &mm_facts,
    });
    assert_eq!(
        runtime_fe, pure_fe,
        "hot.rs and pure builder must match 1:1"
    );
    assert!(!pure_fe.iter().any(|a| a == "-Xfrontend"));
    assert!(pure_fe.iter().any(|a| a == "-enable-implicit-dynamic"));
    assert!(pure_fe
        .windows(2)
        .any(|w| w[0] == "-module-cache-path" && w[1] == mc_dir.display().to_string()));
}

#[test]
fn golden_clang_compile_argv_and_cache_key_parity_across_languages_and_layer_a() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let mc = root.join("mc");
    let pch = root.join("Prefix.pch");
    let mm = root.join("deps/module.modulemap");
    fs::create_dir_all(mm.parent().unwrap()).unwrap();
    fs::write(&pch, "// pch\n").unwrap();
    fs::write(&mm, "module Dep {}\n").unwrap();

    let hdr_fps = CTargetHeaderFingerprints {
        with_pch: [0x11u8; 32],
        without_pch: [0x22u8; 32],
    };
    let tc = recorded_toolchain_facts();
    let mut target = minimal_pbx_target(
        "MixedLib",
        "com.apple.product-type.framework",
        &[
            ("CLANG_ENABLE_MODULES", "YES"),
            ("CLANG_MODULES_AUTOLINK", "NO"),
            ("GCC_FAST_MATH", "YES"),
            ("GCC_ENABLE_CPP_EXCEPTIONS", "NO"),
            ("GCC_ENABLE_EXCEPTIONS", "YES"),
            ("GCC_C_LANGUAGE_STANDARD", "gnu11"),
            ("CLANG_CXX_LANGUAGE_STANDARD", "gnucxx20"),
            ("CLANG_CXX_LIBRARY", "libc++"),
            ("GCC_NO_COMMON_BLOCKS", "YES"),
            ("ENABLE_STRICT_OBJC_MSGSEND", "YES"),
        ],
    );
    target.prefix_header = Some(pch.clone());

    for (fname, lang, per_file_flags) in [
        ("unit.c", SourceLanguage::C, Vec::new()),
        ("unit.cpp", SourceLanguage::Cpp, Vec::new()),
        ("unit.m", SourceLanguage::ObjC, svec(&["-DPER_M=1"])),
        ("unit.mm", SourceLanguage::ObjCpp, svec(&["-fno-objc-arc"])),
    ] {
        let src_path = root.join(fname);
        let src_bytes = format!("// {fname}\nint x = 1;\n");
        fs::write(&src_path, &src_bytes).unwrap();
        let src_digest: [u8; 32] = Sha256::digest(src_bytes.as_bytes()).into();
        let pbx_src = PbxSourceFile {
            path: src_path.clone(),
            language: lang.clone(),
            compiler_flags: per_file_flags.clone(),
        };
        let (rt_flags, rt_unhashed, rt_hdr_fp) =
            super::objc_fw::build_c_source_compile_args(&CSourceCompileArgsSpec {
                target: &target,
                src: &pbx_src,
                triple: "arm64-apple-ios17.0-simulator",
                sdk_path: &tc.sdk_path,
                developer_dir: None,
                is_debug: false,
                is_appex: false,
                emit_debug_info: true,
                source_root: root,
                shared_module_cache: &mc,
                generated_hdr_dir: None,
                effective_header_dirs: &[root.join("Include")],
                framework_dirs: &[root.join("Frameworks")],
                dep_modulemaps: std::slice::from_ref(&mm),
                own_framework_module_name: Some("MixedLib"),
                extra_c_defs: &["-DEXTRA=1".into()],
                extra_cflags: &["-Wall".into()],
                extra_cxxflags: &["-Wextra".into()],
                xcf_clang_flags: &[],
                extra_pre_flags: &[],
                hdr_fps: &hdr_fps,
            });
        let opt_flag = super::toolchain::resolve_clang_opt_flag(&target.build_settings, false);
        let layer_a_flags = super::clang_settings::clang_codegen_setting_flags_for_developer_dir(
            &target.build_settings,
            &lang,
            &opt_flag,
            true,
            None,
        );
        let eff_hdrs = vec![root.join("Include")];
        let fw_dirs = vec![root.join("Frameworks")];
        let mm_facts = vec![FileExistenceFact::new(mm.clone(), true)];
        let pch_fact = FileExistenceFact::new(pch.clone(), true);
        let extra_c_defs = svec(&["-DEXTRA=1"]);
        let extra_cflags = svec(&["-Wall"]);
        let extra_cxxflags = svec(&["-Wextra"]);
        let (planned_hashed, planned_unhashed, planned_hdr_fp) = build_clang_flags_pure(
            &ClangFlagsSpec {
                build_settings: &target.build_settings,
                language: &lang,
                per_file_flags: &per_file_flags,
                triple: "arm64-apple-ios17.0-simulator",
                is_debug: false,
                is_appex: false,
                emit_debug_info: true,
                source_root: root,
                shared_module_cache: &mc,
                generated_hdr_dir: None,
                effective_header_dirs: &eff_hdrs,
                framework_dirs: &fw_dirs,
                dep_modulemaps: &mm_facts,
                own_framework_module_name: Some("MixedLib"),
                extra_c_defs: &extra_c_defs,
                extra_cflags: &extra_cflags,
                extra_cxxflags: &extra_cxxflags,
                xcf_clang_flags: &[],
                extra_pre_flags: &[],
                layer_a_flags: &layer_a_flags,
                prefix_header: Some(&pch_fact),
                hdr_fp_with_pch: hdr_fps.with_pch,
                hdr_fp_without_pch: hdr_fps.without_pch,
            },
            &tc.sdk_path,
        );
        let norm_roots = NormalizationRoots::from_roots(NormalizationRootPaths {
            source_root: Some(root),
            shared_module_cache: Some(&mc),
            ..Default::default()
        });
        let planned_key = compute_clang_cache_key_pure(&ClangCacheKeyInput {
            rel: fname,
            norm_roots: &norm_roots,
            flags: &planned_hashed,
            tc_domain: &tc.tc_domain,
            hdr_fingerprint: &planned_hdr_fp,
            source_len: src_bytes.len() as u64,
            source_digest: &src_digest,
            cocoapods_state_digest: None,
        });
        assert_eq!(planned_hashed, rt_flags, "hashed_flags for {fname}");
        assert_eq!(planned_unhashed, rt_unhashed, "unhashed_flags for {fname}");
        assert_eq!(planned_hdr_fp, rt_hdr_fp, "hdr_fp for {fname}");

        // Exact full-vector characterization pinned against `df49f1cd` `objc_fw.rs` (not just a
        // self-comparison between caller and callee).
        let sdk_s = tc.sdk_path.display().to_string();
        let inc_s = root.join("Include").display().to_string();
        let fw_s = root.join("Frameworks").display().to_string();
        let mm_s = mm.display().to_string();
        let mm_dir_s = mm.parent().unwrap().display().to_string();
        let pch_s = pch.display().to_string();
        let mc_s = mc.display().to_string();
        let root_s = root.display().to_string();
        let mut expected_hashed: Vec<String> = vec![
            "-target".into(),
            "arm64-apple-ios17.0-simulator".into(),
            "-isysroot".into(),
            sdk_s,
            "-O2".into(),
            "-g".into(),
        ];
        match lang {
            SourceLanguage::C => {
                expected_hashed.extend(svec(&["-fno-common", "-std=gnu11"]));
                expected_hashed.extend(layer_a_flags.iter().cloned());
                expected_hashed.extend(svec(&["-DEXTRA=1", "-Wall", "-I"]));
                expected_hashed.push(inc_s);
            }
            SourceLanguage::Cpp => {
                expected_hashed.extend(svec(&[
                    "-fno-common",
                    "-std=gnu++20",
                    "-stdlib=libc++",
                    "-fno-exceptions",
                ]));
                expected_hashed.extend(layer_a_flags.iter().cloned());
                expected_hashed.extend(svec(&["-DEXTRA=1", "-Wextra", "-I"]));
                expected_hashed.push(inc_s);
            }
            SourceLanguage::ObjC => {
                expected_hashed.extend(svec(&[
                    "-fobjc-arc",
                    "-DOBJC_OLD_DISPATCH_PROTOTYPES=0",
                    "-fno-common",
                    "-fmodules",
                    "-fmodule-name=MixedLib",
                    "-std=gnu11",
                ]));
                expected_hashed.extend(layer_a_flags.iter().cloned());
                expected_hashed.extend(svec(&["-DEXTRA=1", "-Wall", "-I"]));
                expected_hashed.push(inc_s);
                expected_hashed.push("-DPER_M=1".into());
            }
            SourceLanguage::ObjCpp => {
                expected_hashed.extend(svec(&[
                    "-DOBJC_OLD_DISPATCH_PROTOTYPES=0",
                    "-fno-common",
                    "-fmodules",
                    "-fmodule-name=MixedLib",
                    "-std=gnu++20",
                    "-stdlib=libc++",
                    "-fno-exceptions",
                ]));
                expected_hashed.extend(layer_a_flags.iter().cloned());
                expected_hashed.extend(svec(&["-DEXTRA=1", "-Wextra", "-I"]));
                expected_hashed.push(inc_s);
                expected_hashed.push("-fno-objc-arc".into());
            }
            _ => unreachable!(),
        }
        assert_eq!(
            planned_hashed, expected_hashed,
            "full df49f1cd hashed_flags characterization for {fname}"
        );

        let mut expected_unhashed: Vec<String> = vec![
            format!("-fdebug-prefix-map={root_s}=/^src"),
            "-fdebug-compilation-dir=/^src".into(),
        ];
        if matches!(lang, SourceLanguage::ObjC | SourceLanguage::ObjCpp) {
            expected_unhashed.extend([
                format!("-fmodules-cache-path={mc_s}"),
                format!("-fmodule-map-file={mm_s}"),
                "-I".into(),
                mm_dir_s,
            ]);
        }
        expected_unhashed.extend(["-F".into(), fw_s, "-include".into(), pch_s]);
        assert_eq!(
            planned_unhashed, expected_unhashed,
            "full df49f1cd unhashed_flags characterization for {fname}"
        );

        assert!(
            planned_hashed.contains(&"-fno-autolink".to_string()),
            "Layer A -fno-autolink for {fname}"
        );
        assert!(
            planned_hashed.contains(&"-ffast-math".to_string()),
            "Layer A -ffast-math for {fname}"
        );
        if matches!(lang, SourceLanguage::Cpp | SourceLanguage::ObjCpp) {
            let no_exc = planned_hashed
                .iter()
                .position(|f| f == "-fno-exceptions")
                .expect("-fno-exceptions");
            let yes_exc = planned_hashed
                .iter()
                .position(|f| f == "-fexceptions")
                .expect("-fexceptions");
            assert!(
                no_exc < yes_exc,
                "GCC_ENABLE_CPP_EXCEPTIONS=NO + GCC_ENABLE_EXCEPTIONS=YES ordering for {fname}: {planned_hashed:?}"
            );
        }

        // Exact cache key digest parity with runtime `compute_c_file_cache_key_with_cas_roots_and_pods`
        let rt_key = super::clang_compile::compute_c_file_cache_key_with_cas_roots_and_pods(
            &src_path,
            root,
            None,
            None,
            None,
            &rt_flags,
            &tc.tc_domain,
            &rt_hdr_fp,
            None,
            None,
        )
        .unwrap();
        assert_eq!(planned_key, rt_key, "key for {fname}");
    }
}

#[test]
fn golden_link_app_framework_and_test_bundle_argv_and_env_invariance() {
    let tc = recorded_toolchain_facts();
    let sdk_s = tc.sdk_path.display().to_string();
    let sdk_swift_s = tc.sdk_path.join("usr/lib/swift").display().to_string();
    let tc_swift_s = tc
        .toolchain_usr_dir
        .join("lib/swift/iphonesimulator")
        .display()
        .to_string();
    let test_fw_s = tc.test_framework_search_dirs[0].display().to_string();
    let plat_pfw_s = tc
        .platform_dev_dir
        .join("Library/PrivateFrameworks")
        .display()
        .to_string();
    let plat_usr_lib_s = tc.platform_dev_dir.join("usr/lib").display().to_string();

    let mut app_target = minimal_pbx_target(
        "DemoApp",
        "com.apple.product-type.application",
        &[
            ("OTHER_SWIFT_FLAGS", "-enable-implicit-dynamic"),
            ("DEAD_CODE_STRIPPING", "YES"),
        ],
    );
    app_target.system_frameworks = vec!["UIKit".to_string()];
    app_target.sources = vec![PbxSourceFile {
        path: PathBuf::from("/src/App.swift"),
        language: SourceLanguage::Swift,
        compiler_flags: Vec::new(),
    }];

    let (app_link_flags, app_dep_link_flags, app_key_flags) = build_link_flags_and_key_flags_pure(
        &LinkFlagsSpec {
            target: &app_target,
            is_dylib: false,
            is_appex: false,
            is_unit_test: false,
            export_dynamic: true,
            bundle_loader: None,
            is_debug: true,
            install_name: None,
            triple: "arm64-apple-ios17.0-simulator",
            filtered_other_ldflags: &[],
            ld_setting_flags: &[],
            product_entry_point: None,
            product_libs: &[],
            linked_deps: &[],
            spm_deps: &[],
            all_linked_xcfs: &[],
            has_simulator_entitlements: true,
            llvm_lto: LlvmLtoMode::Thin,
        },
        &tc,
    );
    let app_objs = vec![PathBuf::from("/work/objs/App.o")];
    let app_clang_args = build_link_clang_args_pure(&LinkClangArgsSpec {
        target: &app_target,
        is_debug: true,
        object_files: &app_objs,
        spm_deps: &[],
        linked_deps: &[],
        link_flags: &app_link_flags,
        dep_link_flags: &app_dep_link_flags,
        output_path: Path::new("/work/DemoApp.app/DemoApp"),
        sim_ent_paths: Some((
            Path::new("/tmp/app.sim.xcent"),
            Path::new("/tmp/app.sim.xcent.der"),
        )),
        llvm_lto: LlvmLtoMode::Thin,
        lto_obj_path: Some(Path::new("/work/lto/lto-thin.o")),
        lto_cache_dir: Some(Path::new("/cache/lto-cache")),
    });
    let expected_app_link_flags = vec![
        "-target".to_string(),
        "arm64-apple-ios17.0-simulator".to_string(),
        "-isysroot".to_string(),
        sdk_s.clone(),
        "-L".to_string(),
        sdk_swift_s.clone(),
        "-L".to_string(),
        tc_swift_s.clone(),
        "-Xlinker".to_string(),
        "-no_deduplicate".to_string(),
        "-Xlinker".to_string(),
        "-reproducible".to_string(),
        "-Xlinker".to_string(),
        "-dead_strip".to_string(),
        "-Xlinker".to_string(),
        "-export_dynamic".to_string(),
        "-Xlinker".to_string(),
        "-interposable".to_string(),
    ];
    assert_eq!(app_link_flags, expected_app_link_flags);
    assert_eq!(
        app_dep_link_flags,
        svec(&["-framework", "UIKit", "-fobjc-link-runtime"])
    );
    let mut expected_app_key_flags = expected_app_link_flags.clone();
    expected_app_key_flags.extend(svec(&[
        "-framework",
        "UIKit",
        "-fobjc-link-runtime",
        "--llvm-lto=thin",
        "--sim-entitlements-v1",
    ]));
    assert_eq!(app_key_flags, expected_app_key_flags);
    let mut expected_app_clang_args = expected_app_link_flags;
    expected_app_clang_args.extend(svec(&[
        "/work/objs/App.o",
        "-framework",
        "UIKit",
        "-fobjc-link-runtime",
        "-Xlinker",
        "-sectcreate",
        "-Xlinker",
        "__TEXT",
        "-Xlinker",
        "__entitlements",
        "-Xlinker",
        "/tmp/app.sim.xcent",
        "-Xlinker",
        "-sectcreate",
        "-Xlinker",
        "__TEXT",
        "-Xlinker",
        "__ents_der",
        "-Xlinker",
        "/tmp/app.sim.xcent.der",
        "-Xlinker",
        "-object_path_lto",
        "-Xlinker",
        "/work/lto/lto-thin.o",
        "-Xlinker",
        "-cache_path_lto",
        "-Xlinker",
        "/cache/lto-cache",
        "-o",
        "/work/DemoApp.app/DemoApp",
    ]));
    assert_eq!(app_clang_args, expected_app_clang_args);

    // Dynamic mergeable framework (full df49f1cd characterization)
    let fw_target = minimal_pbx_target(
        "MyKit",
        "com.apple.product-type.framework",
        &[("MERGEABLE_LIBRARY", "YES")],
    );
    let (fw_link_flags, _, _) = build_link_flags_and_key_flags_pure(
        &LinkFlagsSpec {
            target: &fw_target,
            is_dylib: true,
            is_appex: false,
            is_unit_test: false,
            export_dynamic: false,
            bundle_loader: None,
            is_debug: false,
            install_name: Some("@rpath/MyKit.framework/MyKit"),
            triple: "arm64-apple-ios17.0-simulator",
            filtered_other_ldflags: &[],
            ld_setting_flags: &[],
            product_entry_point: None,
            product_libs: &[],
            linked_deps: &[],
            spm_deps: &[],
            all_linked_xcfs: &[],
            has_simulator_entitlements: false,
            llvm_lto: LlvmLtoMode::Off,
        },
        &tc,
    );
    let expected_fw_link_flags = vec![
        "-target".to_string(),
        "arm64-apple-ios17.0-simulator".to_string(),
        "-isysroot".to_string(),
        sdk_s.clone(),
        "-L".to_string(),
        sdk_swift_s.clone(),
        "-L".to_string(),
        tc_swift_s.clone(),
        "-dynamiclib".to_string(),
        "-install_name".to_string(),
        "@rpath/MyKit.framework/MyKit".to_string(),
        "-Xlinker".to_string(),
        "-make_mergeable".to_string(),
        "-Os".to_string(),
        "-Xlinker".to_string(),
        "-reproducible".to_string(),
        "-Xlinker".to_string(),
        "-dead_strip".to_string(),
    ];
    assert_eq!(fw_link_flags, expected_fw_link_flags);

    // Unit-test bundle with `-bundle_loader` (full df49f1cd characterization)
    let test_target = minimal_pbx_target(
        "DemoAppTests",
        "com.apple.product-type.bundle.unit-test",
        &[],
    );
    let (test_link_flags, _, _) = build_link_flags_and_key_flags_pure(
        &LinkFlagsSpec {
            target: &test_target,
            is_dylib: false,
            is_appex: false,
            is_unit_test: true,
            export_dynamic: false,
            bundle_loader: Some(Path::new("/work/DemoApp.app/DemoApp")),
            is_debug: true,
            install_name: None,
            triple: "arm64-apple-ios17.0-simulator",
            filtered_other_ldflags: &[],
            ld_setting_flags: &[],
            product_entry_point: None,
            product_libs: &[],
            linked_deps: &[],
            spm_deps: &[],
            all_linked_xcfs: &[],
            has_simulator_entitlements: false,
            llvm_lto: LlvmLtoMode::Off,
        },
        &tc,
    );
    let expected_test_link_flags = vec![
        "-target".to_string(),
        "arm64-apple-ios17.0-simulator".to_string(),
        "-isysroot".to_string(),
        sdk_s,
        "-L".to_string(),
        sdk_swift_s,
        "-L".to_string(),
        tc_swift_s,
        "-bundle".to_string(),
        "-F".to_string(),
        test_fw_s.clone(),
        "-Xlinker".to_string(),
        "-rpath".to_string(),
        "-Xlinker".to_string(),
        test_fw_s,
        "-F".to_string(),
        plat_pfw_s.clone(),
        "-Xlinker".to_string(),
        "-rpath".to_string(),
        "-Xlinker".to_string(),
        plat_pfw_s,
        "-L".to_string(),
        plat_usr_lib_s.clone(),
        "-Xlinker".to_string(),
        "-rpath".to_string(),
        "-Xlinker".to_string(),
        plat_usr_lib_s,
        "-Xlinker".to_string(),
        "-rpath".to_string(),
        "-Xlinker".to_string(),
        "@loader_path/Frameworks".to_string(),
        "-framework".to_string(),
        "XCTest".to_string(),
        "-lXCTestSwiftSupport".to_string(),
        "-framework".to_string(),
        "Testing".to_string(),
        "-Xlinker".to_string(),
        "-bundle_loader".to_string(),
        "-Xlinker".to_string(),
        "/work/DemoApp.app/DemoApp".to_string(),
        "-Xlinker".to_string(),
        "-no_deduplicate".to_string(),
        "-Xlinker".to_string(),
        "-reproducible".to_string(),
        "-Xlinker".to_string(),
        "-dead_strip".to_string(),
    ];
    assert_eq!(test_link_flags, expected_test_link_flags);
}

#[test]
fn link_dep_matches_name_parity_case_sensitive_module_stripped_and_app_targets() {
    use super::cocoapods::dep_matches_link_name;

    // Case-sensitivity: lowercase dep `security` must NOT suppress Apple's `-framework Security`.
    assert!(!dep_matches_link_name("security", "security", "Security"));
    assert!(dep_matches_link_name("Security", "Security", "Security"));
    // `module_name == stripped_raw`: product `MyStaticLib` with module `CoreCrypto` suppresses
    // `-lCoreCrypto` and `-llibCoreCrypto`.
    assert!(dep_matches_link_name(
        "MyStaticLib",
        "CoreCrypto",
        "libCoreCrypto"
    ));
    assert!(dep_matches_link_name(
        "MyStaticLib",
        "CoreCrypto",
        "CoreCrypto"
    ));
    assert!(!dep_matches_link_name(
        "MyStaticLib",
        "corecrypto",
        "libCoreCrypto"
    ));

    let tc = recorded_toolchain_facts();
    let mut app_target = minimal_pbx_target("App", "com.apple.product-type.application", &[]);
    app_target.system_frameworks = vec!["Security".to_string(), "AppCompanion".to_string()];
    app_target.system_libraries = vec!["libCoreCrypto".to_string(), "sqlite3".to_string()];
    let linked_deps = vec![
        // Lowercase `security` must NOT suppress system `-framework Security`.
        LinkDepFact {
            module_name: "security".to_string(),
            product_name: "security".to_string(),
            product_type: "com.apple.product-type.library.static".to_string(),
            link_path: None,
            framework_bundle: None,
            is_mergeable: false,
            has_cxx: false,
            has_swift: false,
            has_spm_deps: false,
            is_appex_or_app: false,
            dynamic_export_digest: None,
        },
        // `module_name == stripped_raw` suppresses `-llibCoreCrypto`.
        LinkDepFact {
            module_name: "CoreCrypto".to_string(),
            product_name: "MyStaticLib".to_string(),
            product_type: "com.apple.product-type.library.static".to_string(),
            link_path: None,
            framework_bundle: None,
            is_mergeable: false,
            has_cxx: false,
            has_swift: false,
            has_spm_deps: false,
            is_appex_or_app: false,
            dynamic_export_digest: None,
        },
        // App/appex dep matching `AppCompanion` suppresses duplicate `-framework AppCompanion`
        // matching `df49f1cd` `link.rs:1136-1158`.
        LinkDepFact {
            module_name: "AppCompanion".to_string(),
            product_name: "AppCompanion".to_string(),
            product_type: "com.apple.product-type.application".to_string(),
            link_path: None,
            framework_bundle: None,
            is_mergeable: false,
            has_cxx: false,
            has_swift: false,
            has_spm_deps: false,
            is_appex_or_app: true,
            dynamic_export_digest: None,
        },
    ];
    let (_, dep_link_flags, _) = build_link_flags_and_key_flags_pure(
        &LinkFlagsSpec {
            target: &app_target,
            is_dylib: false,
            is_appex: false,
            is_unit_test: false,
            export_dynamic: false,
            bundle_loader: None,
            is_debug: true,
            install_name: None,
            triple: "arm64-apple-ios17.0-simulator",
            filtered_other_ldflags: &[],
            ld_setting_flags: &[],
            product_entry_point: None,
            product_libs: &[],
            linked_deps: &linked_deps,
            spm_deps: &[],
            all_linked_xcfs: &[],
            has_simulator_entitlements: false,
            llvm_lto: LlvmLtoMode::Off,
        },
        &tc,
    );
    assert_eq!(
        dep_link_flags,
        svec(&["-framework", "Security", "-lsqlite3"])
    );
}

#[test]
fn normalization_roots_are_lexical_path_boundary_safe_and_handle_darwin_var_aliases() {
    let roots = NormalizationRoots::from_lexical_roots(NormalizationRootPaths {
        source_root: Some(Path::new("/var/folders/ab/proj/")),
        cache_dir: Some(Path::new("/tmp/c/")),
        ..Default::default()
    });
    // `/tmp/c` must NEVER mangle `/tmp/cache2/a` into `$CACHEache2/a`.
    assert_eq!(
        normalize_breakdown_arg("-I/tmp/cache2/a", &roots),
        "-I/tmp/cache2/a"
    );
    assert_eq!(
        normalize_breakdown_arg("-I/tmp/c/clang", &roots),
        "-I$CACHE/clang"
    );
    assert_eq!(normalize_breakdown_arg("/tmp/c", &roots), "$CACHE");
    // `/var/folders/...` and `/private/var/folders/...` normalize identically with zero I/O.
    assert_eq!(
        normalize_breakdown_arg("-I/var/folders/ab/proj/Sources", &roots),
        "-I/^src/Sources"
    );
    assert_eq!(
        normalize_breakdown_arg("-I/private/var/folders/ab/proj/Sources", &roots),
        "-I/^src/Sources"
    );
    assert_eq!(
        roots.normalize_cache_key_arg("-I/private/var/folders/ab/proj/Headers"),
        "-I/^src/Headers"
    );
    assert_eq!(
        roots.normalize_cache_key_arg("-I/tmp/cache2/a"),
        "-I/tmp/cache2/a"
    );
    // Attached Clang search-path options must respect path boundaries too (NIT 2).
    for (flag, expected) in [
        ("-idirafter/var/folders/ab/proj/inc", "-idirafter/^src/inc"),
        (
            "-cxx-isystem/private/var/folders/ab/proj/inc",
            "-cxx-isystem/^src/inc",
        ),
        (
            "-iwithprefix/var/folders/ab/proj/inc",
            "-iwithprefix/^src/inc",
        ),
        (
            "-iwithprefixbefore/var/folders/ab/proj/inc",
            "-iwithprefixbefore/^src/inc",
        ),
        (
            "-iwithsysroot/var/folders/ab/proj/inc",
            "-iwithsysroot/^src/inc",
        ),
        (
            "-iframeworkwithsysroot/var/folders/ab/proj/fw",
            "-iframeworkwithsysroot/^src/fw",
        ),
        (
            "-isystem-after/var/folders/ab/proj/inc",
            "-isystem-after/^src/inc",
        ),
    ] {
        assert_eq!(
            normalize_breakdown_arg(flag, &roots),
            expected,
            "breakdown attached flag {flag}"
        );
        assert_eq!(
            roots.normalize_cache_key_arg(flag),
            expected,
            "cache key attached flag {flag}"
        );
    }
    assert_eq!(
        normalize_breakdown_arg("-idirafter/tmp/cache2/a", &roots),
        "-idirafter/tmp/cache2/a"
    );

    // At the I/O boundary, symlinked roots precompute their canonical alias once.
    #[cfg(unix)]
    {
        let td = tempfile::tempdir().unwrap();
        let real_dir = td.path().join("real-repo");
        let sym_dir = td.path().join("sym-repo");
        fs::create_dir_all(&real_dir).unwrap();
        std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
        let io_roots = NormalizationRoots::from_roots(NormalizationRootPaths {
            source_root: Some(&sym_dir),
            ..Default::default()
        });
        assert_eq!(
            io_roots.normalize_breakdown_arg(&format!("-I{}/Sources", sym_dir.display())),
            "-I/^src/Sources"
        );
        assert_eq!(
            io_roots.normalize_breakdown_arg(&format!("-I{}/Sources", real_dir.display())),
            "-I/^src/Sources"
        );
    }
}

#[test]
fn clang_breakdowns_for_same_source_in_two_targets_have_distinct_action_ids_and_targets() {
    let roots = NormalizationRoots::from_lexical_roots(NormalizationRootPaths {
        source_root: Some(Path::new("/src")),
        ..Default::default()
    });
    let app_flags = svec(&["-target", "arm64-apple-ios17.0-simulator", "-DAPP=1"]);
    let widget_flags = svec(&[
        "-target",
        "arm64-apple-ios17.0-simulator",
        "-fapplication-extension",
        "-DWIDGET=1",
    ]);
    let app_bd = build_clang_action_breakdown(ClangBreakdownSpec {
        target_name: "App",
        rel: "Sources/Shared.c",
        source_digest: [0x11u8; 32],
        hdr_fingerprint: [0x22u8; 32],
        flags: &app_flags,
        roots: &roots,
        tool_ver: "platform=ios-simulator;sdk=18.2;swift=6.2;clang=17.0;tc=0011223344556677"
            .to_string(),
        cocoapods_state_digest: None,
        key: "key-app".to_string(),
        outcome: ActionCacheOutcome::Miss,
    });
    let widget_bd = build_clang_action_breakdown(ClangBreakdownSpec {
        target_name: "AppWidget",
        rel: "Sources/Shared.c",
        source_digest: [0x11u8; 32],
        hdr_fingerprint: [0x22u8; 32],
        flags: &widget_flags,
        roots: &roots,
        tool_ver: "platform=ios-simulator;sdk=18.2;swift=6.2;clang=17.0;tc=0011223344556677"
            .to_string(),
        cocoapods_state_digest: None,
        key: "key-widget".to_string(),
        outcome: ActionCacheOutcome::Miss,
    });
    assert_eq!(app_bd.action_id, "clang:App:Sources/Shared.c");
    assert_eq!(widget_bd.action_id, "clang:AppWidget:Sources/Shared.c");
    assert_eq!(app_bd.target_name, "App");
    assert_eq!(widget_bd.target_name, "AppWidget");
    assert_ne!(app_bd.action_id, widget_bd.action_id);
}

#[test]
fn link_source_inputs_keys_stay_stable_when_new_object_is_inserted() {
    let roots = NormalizationRoots::from_lexical_roots(NormalizationRootPaths {
        source_root: Some(Path::new("/src")),
        work_root: Some(Path::new("/work")),
        ..Default::default()
    });
    let key_flags = svec(&["-target", "arm64-apple-ios17.0-simulator"]);
    let make_breakdown = |paths: &[(&str, [u8; 32])]| {
        let mut source_inputs = BTreeMap::new();
        for (p, d) in paths {
            source_inputs.insert(roots.normalize_breakdown_arg(p), hex::encode(d));
        }
        build_link_action_breakdown(LinkBreakdownSpec {
            target_name: "App",
            product_name: "App",
            key_flags: &key_flags,
            roots: &roots,
            tool_ver: "platform=ios-simulator;sdk=18.2;swift=6.2;clang=17.0;tc=0011223344556677"
                .to_string(),
            source_inputs,
            upstream_abi: BTreeMap::new(),
            link_key: "link-k".to_string(),
            outcome: ActionCacheOutcome::Miss,
        })
    };
    let before = make_breakdown(&[
        ("/work/objs/A.o", [0x11u8; 32]),
        ("/work/objs/C.o", [0x33u8; 32]),
    ]);
    let after = make_breakdown(&[
        ("/work/objs/A.o", [0x11u8; 32]),
        ("/work/objs/B.o", [0x22u8; 32]),
        ("/work/objs/C.o", [0x33u8; 32]),
    ]);
    assert_eq!(
        before.source_inputs.get("$WORK/objs/C.o"),
        after.source_inputs.get("$WORK/objs/C.o"),
        "inserting B.o must not shift C.o's key in link source_inputs"
    );
    assert!(after.source_inputs.contains_key("$WORK/objs/B.o"));
}

#[test]
fn cas_counters_truncation_counts_only_dropped_misses_and_misses_evict_hits() {
    let make_bd = |id: String, outcome: ActionCacheOutcome| ActionKeyBreakdown {
        action_id: id,
        target_name: "App".to_string(),
        kind: ActionKind::ClangCompile,
        tool_ver: "tc".to_string(),
        normalized_argv: vec!["-O0".to_string()],
        env: BTreeMap::new(),
        source_inputs: BTreeMap::new(),
        upstream_abi: BTreeMap::new(),
        pcm_hash: None,
        digest: "d".to_string(),
        outcome,
    };

    // 1. 2,500 hits exceeding the 2,048 cap MUST keep `action_breakdowns_truncated == 0` so
    //    downstream non-compile misses are never misattributed to truncation.
    let c1 = CasCounters::default();
    for i in 0..(CasCounters::MAX_RECORDED_BREAKDOWNS + 500) {
        let id = format!("clang:App:hit_{i}.c");
        c1.record_action_breakdown_with(&id, ActionCacheOutcome::Hit, || {
            make_bd(id.clone(), ActionCacheOutcome::Hit)
        });
    }
    assert_eq!(c1.take_action_breakdowns_truncated(), 0);

    // 2. Real misses arriving after 2,048 hits evict recorded hits so every miss is preserved.
    for i in 0..3 {
        let id = format!("clang:App:miss_{i}.c");
        c1.record_action_breakdown_with(&id, ActionCacheOutcome::Miss, || {
            make_bd(id.clone(), ActionCacheOutcome::Miss)
        });
    }
    assert_eq!(c1.take_action_breakdowns_truncated(), 0);
    let recorded = c1.take_action_breakdowns();
    assert_eq!(recorded.len(), CasCounters::MAX_RECORDED_BREAKDOWNS);
    let recorded_misses = recorded
        .iter()
        .filter(|b| b.outcome == ActionCacheOutcome::Miss)
        .count();
    assert_eq!(recorded_misses, 3);

    // 3. Only when all 2,048 slots are already occupied by misses does overflow count as truncated.
    let c2 = CasCounters::default();
    for i in 0..(CasCounters::MAX_RECORDED_BREAKDOWNS + 5) {
        let id = format!("clang:App:miss_{i}.c");
        c2.record_action_breakdown_with(&id, ActionCacheOutcome::Miss, || {
            make_bd(id.clone(), ActionCacheOutcome::Miss)
        });
    }
    assert_eq!(c2.take_action_breakdowns_truncated(), 5);
    assert_eq!(
        c2.take_action_breakdowns().len(),
        CasCounters::MAX_RECORDED_BREAKDOWNS
    );
}

#[test]
fn plan_dynamic_swift_argv_for_prepared_rewrites_frontend_and_driver_only() {
    let tc = recorded_toolchain_facts();
    let clang_flags = svec(&["-target", "arm64-apple-ios17.0-simulator", "-O0"]);
    let clang_argv = build_clang_single_file_argv_pure(
        Path::new("/src/Helper.c"),
        Path::new("/work/Helper.o"),
        None,
        &clang_flags,
        &[],
        None,
        true,
    );

    let empty_settings = BTreeMap::new();
    let base_flags = build_xcode_swift_base_flags_pure(&XcodeSwiftBaseFlagsSpec {
        triple: "arm64-apple-ios17.0-simulator",
        sdk_path: &tc.sdk_path,
        developer_dir: None,
        module_name: "DemoApp",
        build_settings: &empty_settings,
        opt_flag: "-Onone",
        llvm_lto: LlvmLtoMode::Off,
        emit_debug_info: true,
        enable_testing: true,
        app_ext_api_only: false,
        is_unit_test: false,
        is_lib: false,
        has_main_swift: true,
        testing_swift_flags: &[],
        filtered_other_swift_flags: &[],
        extra_c_defs: &[],
        xcf_swiftc_flags: &[],
        host_plugin_flags: &[],
        macro_plugin_flags: &[],
    });
    let mut driver_common = base_flags.clone();
    driver_common.extend(svec(&[
        "-file-compilation-dir",
        "/src",
        "-module-cache-path",
        "/shared/modcache",
    ]));
    let fe_common = lower_swiftc_to_frontend_common(
        &driver_common,
        tc.sdk_target,
        &tc.sdk_version,
        true,
        tc.session_file.as_deref(),
        &tc.frontend_plugin_args,
    );
    let swift_inputs = svec(&["main.swift"]);
    let swift_fe_argv = build_swift_frontend_emit_module_args_pure(&SwiftEmitModuleArgSpec {
        mod_dst: Path::new("/work/swift-inc/DemoApp.swiftmodule"),
        abi_dst: None,
        objc_header_arg: None,
        force_enable_testing: false,
        objc_header_before_skip_bodies: false,
        fe_common: &fe_common,
        input_args: &swift_inputs,
    });
    assert!(swift_fe_argv.contains(&"-module-cache-path".to_string()));

    let prep = super::explicit_modules::PreparedExplicitModules {
        frontend_args: svec(&[
            "-disable-implicit-swift-modules",
            "-explicit-swift-module-map-file",
            "/work/explicit/swift-module-map.json",
            "-Xcc",
            "-fno-implicit-modules",
            "-Xcc",
            "-fmodule-file=Foundation=/cache/explicit-modules/f00d1234.pcm",
        ]),
        bridging_pch_path: None,
    };

    // Clang invocations stay untouched byte-for-byte.
    let dyn_clang =
        plan_dynamic_swift_argv_for_prepared(ToolKind::Clang, clang_argv.clone(), &prep);
    assert_eq!(dyn_clang, clang_argv);

    // `swift-frontend` receives raw explicit-module frontend flags.
    let dyn_fe =
        plan_dynamic_swift_argv_for_prepared(ToolKind::SwiftFrontend, swift_fe_argv, &prep);
    assert!(
        dyn_fe.contains(&"-disable-implicit-swift-modules".to_string()),
        "{dyn_fe:?}"
    );
    assert!(
        dyn_fe.contains(&"-explicit-swift-module-map-file".to_string()),
        "{dyn_fe:?}"
    );
    assert!(!dyn_fe.contains(&"-module-cache-path".to_string()));

    // `swiftc` driver receives `-Xfrontend`-wrapped explicit-module flags.
    let dyn_driver = plan_dynamic_swift_argv_for_prepared(ToolKind::Swiftc, driver_common, &prep);
    assert!(
        dyn_driver
            .windows(2)
            .any(|w| w[0] == "-Xfrontend" && w[1] == "-disable-implicit-swift-modules"),
        "{dyn_driver:?}"
    );
    assert!(!dyn_driver.contains(&"-module-cache-path".to_string()));
}

#[test]
fn swift_source_input_virtual_and_disk_views_and_reader_bounds() {
    let v = SwiftSourceInput::from_virtual(
        PathBuf::from("/nonexistent/App.swift"),
        "App.swift".to_string(),
        "preview-v1",
        b"struct VirtualApp {}\n".to_vec(),
    );
    assert_eq!(v.read_utf8().unwrap(), "struct VirtualApp {}\n");
    assert_eq!(v.byte_len, 21);
    assert_eq!(
        v.view,
        SwiftSourceView::Virtual {
            original_path: PathBuf::from("/nonexistent/App.swift"),
            shadow_path: PathBuf::new(),
            content_sha256: v.content_digest,
            variant_id: "preview-v1".to_string(),
            bytes: b"struct VirtualApp {}\n".to_vec(),
        }
    );

    let td = tempfile::tempdir().unwrap();
    let p = td.path().join("Disk.swift");
    fs::write(&p, "struct DiskApp {}\n").unwrap();
    let d = SwiftSourceInput::from_disk(p.clone(), "Disk.swift".to_string()).unwrap();
    assert_eq!(d.read_utf8().unwrap(), "struct DiskApp {}\n");
    let (bytes, sha) = SwiftSourceReader::read_bytes_and_sha256_hex(&p).unwrap();
    assert_eq!(bytes, b"struct DiskApp {}\n");
    assert_eq!(sha, d.digest_hex());

    // Missing file fails closed with context.
    assert!(SwiftSourceReader::read_bytes(&td.path().join("Missing.swift")).is_err());

    // Directory fails closed.
    let dir_p = td.path().join("NotAFile.swift");
    fs::create_dir_all(&dir_p).unwrap();
    assert!(SwiftSourceReader::read_bytes(&dir_p).is_err());

    // Oversized file (`> max_bytes`) fails closed.
    let big_p = td.path().join("Big.swift");
    fs::write(&big_p, vec![b'a'; 64]).unwrap();
    assert!(SwiftSourceReader::read_bytes_with_limit(&big_p, 16, None).is_err());
    assert_eq!(
        SwiftSourceReader::read_bytes_with_limit(&big_p, 64, None)
            .unwrap()
            .len(),
        64
    );

    #[cfg(unix)]
    {
        // FIFO fails closed immediately without blocking!
        let fifo_p = td.path().join("Pipe.swift");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_p)
            .status()
            .expect("mkfifo command");
        assert!(status.success(), "mkfifo failed");
        assert!(
            SwiftSourceReader::read_bytes(&fifo_p).is_err(),
            "FIFO must fail closed immediately without blocking"
        );

        // Symlink confinement: in-tree symlink succeeds; escaping symlink fails closed.
        let repo = td.path().join("repo");
        let outside = td.path().join("outside");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let in_file = repo.join("Real.swift");
        let out_file = outside.join("Secret.swift");
        fs::write(&in_file, "let ok = 1\n").unwrap();
        fs::write(&out_file, "let secret = 2\n").unwrap();
        let in_link = repo.join("InTreeLink.swift");
        let out_link = repo.join("EscapeLink.swift");
        std::os::unix::fs::symlink(&in_file, &in_link).unwrap();
        std::os::unix::fs::symlink(&out_file, &out_link).unwrap();

        assert_eq!(
            SwiftSourceReader::read_bytes_confined(&in_link, &repo).unwrap(),
            b"let ok = 1\n"
        );
        assert!(
            SwiftSourceReader::read_bytes_confined(&out_link, &repo).is_err(),
            "escaping symlink outside confine_root must fail closed"
        );
    }
}

#[test]
fn xcode_swift_base_flags_emits_package_name_and_isolates_cas_digest() {
    let sdk = Path::new("/SDK/iPhoneSimulator.sdk");
    let build_for = |pairs: &[(&str, &str)], other_flags: &[String]| {
        let settings: BTreeMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        let flags = build_xcode_swift_base_flags_pure(&XcodeSwiftBaseFlagsSpec {
            triple: "arm64-apple-ios17.0-simulator",
            sdk_path: sdk,
            developer_dir: None,
            module_name: "PulseDemo",
            build_settings: &settings,
            opt_flag: "-Onone",
            llvm_lto: LlvmLtoMode::Off,
            emit_debug_info: true,
            enable_testing: true,
            app_ext_api_only: false,
            is_unit_test: false,
            is_lib: false,
            has_main_swift: false,
            testing_swift_flags: &[],
            filtered_other_swift_flags: other_flags,
            extra_c_defs: &[],
            xcf_swiftc_flags: &[],
            host_plugin_flags: &[],
            macro_plugin_flags: &[],
        });
        let norm_roots = NormalizationRoots::from_lexical_roots(NormalizationRootPaths {
            source_root: Some(Path::new("/repo")),
            work_root: Some(Path::new("/work")),
            cache_dir: Some(Path::new("/cache")),
            ..Default::default()
        });
        let bd = build_swift_action_breakdown(SwiftBreakdownSpec {
            action_id: "swift:PulseDemo:PulseDemo".to_string(),
            target_name: "PulseDemo",
            kind: ActionKind::SwiftFrontendEmitModule,
            tool_ver: "swift-6.2".to_string(),
            argv_for_key: &flags,
            roots: &norm_roots,
            source_inputs: BTreeMap::new(),
            upstream_abi: BTreeMap::new(),
            pcm_hash: None,
            precomputed_digest: None,
            outcome: ActionCacheOutcome::Planned,
        });
        (flags, bd.digest)
    };

    let (plain_flags, plain_digest) = build_for(&[], &[]);
    assert!(!plain_flags.iter().any(|f| f == "-package-name"));

    let (pkg_flags, pkg_digest) = build_for(&[("SWIFT_PACKAGE_NAME", "pulse")], &[]);
    assert!(
        pkg_flags
            .windows(2)
            .any(|w| w[0] == "-package-name" && w[1] == "pulse"),
        "expected -package-name pulse in base flags: {pkg_flags:?}"
    );
    assert_ne!(
        plain_digest, pkg_digest,
        "SWIFT_PACKAGE_NAME must isolate Swift CAS digest"
    );

    let fe_args = lower_swiftc_args_to_frontend_args(&pkg_flags);
    assert!(
        fe_args
            .windows(2)
            .any(|w| w[0] == "-package-name" && w[1] == "pulse"),
        "swift-frontend lowering must preserve -package-name: {fe_args:?}"
    );

    // Explicit -package-name in OTHER_SWIFT_FLAGS takes precedence without duplication.
    let override_other = svec(&["-package-name", "override_pkg"]);
    let (override_flags, _) = build_for(&[("SWIFT_PACKAGE_NAME", "pulse")], &override_other);
    assert_eq!(
        override_flags
            .iter()
            .filter(|f| f.as_str() == "-package-name")
            .count(),
        1
    );
    assert!(override_flags
        .windows(2)
        .any(|w| w[0] == "-package-name" && w[1] == "override_pkg"));
}

#[test]
fn watch_simulator_toolchain_facts_emit_watchsimulator_swift_lib_and_appex_default_rpaths() {
    let mut watch_sim_tc = recorded_toolchain_facts();
    watch_sim_tc.platform = ApplePlatform::WatchOs;
    watch_sim_tc.sdk_target = xcloom_core::config::SdkTarget::watch_simulator();
    watch_sim_tc.sdk_path = PathBuf::from(
        "/Applications/Xcode.app/Contents/Developer/Platforms/WatchSimulator.platform/Developer/SDKs/WatchSimulator11.2.sdk",
    );
    watch_sim_tc.platform_dev_dir = PathBuf::from(
        "/Applications/Xcode.app/Contents/Developer/Platforms/WatchSimulator.platform/Developer",
    );

    let watch_app = minimal_pbx_target("WatchApp", "com.apple.product-type.application", &[]);
    let (watch_flags, _, _) = build_link_flags_and_key_flags_pure(
        &LinkFlagsSpec {
            target: &watch_app,
            is_dylib: false,
            is_appex: false,
            is_unit_test: false,
            export_dynamic: false,
            bundle_loader: None,
            is_debug: true,
            install_name: None,
            triple: "arm64-apple-watchos10.0-simulator",
            filtered_other_ldflags: &[],
            ld_setting_flags: &[],
            product_entry_point: None,
            product_libs: &[],
            linked_deps: &[],
            spm_deps: &[],
            all_linked_xcfs: &[],
            has_simulator_entitlements: false,
            llvm_lto: LlvmLtoMode::Off,
        },
        &watch_sim_tc,
    );
    let expected_tc_swift = watch_sim_tc
        .toolchain_usr_dir
        .join("lib/swift/watchsimulator")
        .display()
        .to_string();
    assert!(
        watch_flags
            .windows(2)
            .any(|w| w[0] == "-L" && w[1] == expected_tc_swift),
        "watchOS Simulator must pass -L .../usr/lib/swift/watchsimulator (never device watchos): {watch_flags:?}"
    );
    assert!(
        !watch_flags
            .iter()
            .any(|f| f.ends_with("/lib/swift/watchos")),
        "watchOS Simulator link flags must not contain device watchos swift lib dir: {watch_flags:?}"
    );

    // App extension with unset or `$(inherited)`-only LD_RUNPATH_SEARCH_PATHS must NOT receive
    // fabricated `@executable_path/Frameworks` or `@executable_path/../../Frameworks` rpaths
    // (matching Xcode 27.2 `Ld.xcspec` `DefaultValue = ""`), while explicit entries are emitted.
    let ios_tc = recorded_toolchain_facts();
    for settings in [&[][..], &[("LD_RUNPATH_SEARCH_PATHS", "$(inherited)")][..]] {
        let appex = minimal_pbx_target(
            "WidgetExt",
            "com.apple.product-type.app-extension",
            settings,
        );
        let (ext_flags, _, _) = build_link_flags_and_key_flags_pure(
            &LinkFlagsSpec {
                target: &appex,
                is_dylib: false,
                is_appex: true,
                is_unit_test: false,
                export_dynamic: false,
                bundle_loader: None,
                is_debug: true,
                install_name: None,
                triple: "arm64-apple-ios17.0-simulator",
                filtered_other_ldflags: &[],
                ld_setting_flags: &[],
                product_entry_point: None,
                product_libs: &[],
                linked_deps: &[],
                spm_deps: &[],
                all_linked_xcfs: &[],
                has_simulator_entitlements: false,
                llvm_lto: LlvmLtoMode::Off,
            },
            &ios_tc,
        );
        assert!(
            !ext_flags.iter().any(|f| f == "-rpath"),
            "appex with unset LD_RUNPATH_SEARCH_PATHS must emit no -rpath for settings={settings:?}: {ext_flags:?}"
        );
    }
    let explicit_appex = minimal_pbx_target(
        "WidgetExtExplicit",
        "com.apple.product-type.app-extension",
        &[(
            "LD_RUNPATH_SEARCH_PATHS",
            "$(inherited) @executable_path/Frameworks @executable_path/../../Frameworks",
        )],
    );
    let (explicit_ext_flags, _, _) = build_link_flags_and_key_flags_pure(
        &LinkFlagsSpec {
            target: &explicit_appex,
            is_dylib: false,
            is_appex: true,
            is_unit_test: false,
            export_dynamic: false,
            bundle_loader: None,
            is_debug: true,
            install_name: None,
            triple: "arm64-apple-ios17.0-simulator",
            filtered_other_ldflags: &[],
            ld_setting_flags: &[],
            product_entry_point: None,
            product_libs: &[],
            linked_deps: &[],
            spm_deps: &[],
            all_linked_xcfs: &[],
            has_simulator_entitlements: false,
            llvm_lto: LlvmLtoMode::Off,
        },
        &ios_tc,
    );
    assert!(
        explicit_ext_flags
            .windows(4)
            .any(|w| w[1] == "-rpath" && w[3] == "@executable_path/Frameworks")
            && explicit_ext_flags
                .windows(4)
                .any(|w| w[1] == "-rpath" && w[3] == "@executable_path/../../Frameworks"),
        "appex with explicit LD_RUNPATH_SEARCH_PATHS must preserve all entries: {explicit_ext_flags:?}"
    );

    let watch_fe =
        lower_swiftc_to_frontend_common(&[], watch_sim_tc.sdk_target, "11.2", true, None, &[]);
    assert!(
        watch_fe
            .windows(2)
            .any(|w| w[0] == "-target-sdk-name" && w[1] == "watchsimulator11.2"),
        "watchOS Simulator swift-frontend flags must emit -target-sdk-name watchsimulator11.2: {watch_fe:?}"
    );
}

#[test]
fn link_flags_cover_dynamic_spm_syslibroot_pure_objc_rpath_and_weak_frameworks() {
    let mut tc = recorded_toolchain_facts();
    tc.swift_concurrency_min_target = Some("26.0".to_string());

    // 1. Dynamic SwiftPM framework uses `-Xlinker -syslibroot` (not `-isysroot`) so `clang` emits
    //    `LC_BUILD_VERSION.sdk == minos`, matching Xcode 27.2 `swiftc -emit-library`.
    let mut dyn_fw = minimal_pbx_target("DynKit", "com.apple.product-type.framework", &[]);
    dyn_fw.id = "SPM_DYN_demo_DynKit".into();
    let (dyn_flags, _, _) = build_link_flags_and_key_flags_pure(
        &LinkFlagsSpec {
            target: &dyn_fw,
            is_dylib: true,
            is_appex: false,
            is_unit_test: false,
            export_dynamic: false,
            bundle_loader: None,
            is_debug: true,
            install_name: Some("@rpath/DynKit.framework/DynKit"),
            triple: "arm64-apple-ios17.0-simulator",
            filtered_other_ldflags: &[],
            ld_setting_flags: &[],
            product_entry_point: None,
            product_libs: &[],
            linked_deps: &[],
            spm_deps: &[],
            all_linked_xcfs: &[],
            has_simulator_entitlements: false,
            llvm_lto: LlvmLtoMode::Off,
        },
        &tc,
    );
    assert!(
        !dyn_flags.iter().any(|f| f == "-isysroot"),
        "dynamic SPM framework must not pass -isysroot: {dyn_flags:?}"
    );
    assert!(
        dyn_flags
            .windows(4)
            .any(|w| w[0] == "-Xlinker" && w[1] == "-syslibroot" && w[2] == "-Xlinker"),
        "dynamic SPM framework must pass -Xlinker -syslibroot: {dyn_flags:?}"
    );
    assert!(
        dyn_flags
            .windows(4)
            .any(|w| w[1] == "-rpath" && w[3] == "/usr/lib/swift"),
        "dynamic SPM framework below Swift compat cutoff must still emit /usr/lib/swift: {dyn_flags:?}"
    );

    // 2. Pure Objective-C extension omits `/usr/lib/swift`, and emits `-weak_framework` for
    //    weak-linked frameworks unless strongly linked.
    let mut objc_ext = minimal_pbx_target("ObjCExt", "com.apple.product-type.app-extension", &[]);
    objc_ext.sources.push(crate::pbxproj_build::PbxSourceFile {
        path: PathBuf::from("IntentHandler.m"),
        language: crate::pbxproj_build::SourceLanguage::ObjC,
        compiler_flags: Vec::new(),
    });
    objc_ext.system_frameworks = vec!["Foundation".into()];
    objc_ext.weak_system_frameworks = vec!["VisionKit".into(), "Foundation".into()];
    let (ext_flags, dep_flags, _) = build_link_flags_and_key_flags_pure(
        &LinkFlagsSpec {
            target: &objc_ext,
            is_dylib: false,
            is_appex: true,
            is_unit_test: false,
            export_dynamic: false,
            bundle_loader: None,
            is_debug: true,
            install_name: None,
            triple: "arm64-apple-ios15.0-simulator",
            filtered_other_ldflags: &[],
            ld_setting_flags: &[],
            product_entry_point: None,
            product_libs: &[],
            linked_deps: &[],
            spm_deps: &[],
            all_linked_xcfs: &[],
            has_simulator_entitlements: false,
            llvm_lto: LlvmLtoMode::Off,
        },
        &tc,
    );
    assert!(
        !ext_flags
            .windows(4)
            .any(|w| w[1] == "-rpath" && w[3] == "/usr/lib/swift"),
        "pure Objective-C target must omit /usr/lib/swift rpath: {ext_flags:?}"
    );
    assert!(
        dep_flags
            .windows(2)
            .any(|w| w[0] == "-weak_framework" && w[1] == "VisionKit"),
        "weak system framework must emit -weak_framework VisionKit: {dep_flags:?}"
    );
    assert!(
        !dep_flags
            .windows(2)
            .any(|w| w[0] == "-weak_framework" && w[1] == "Foundation")
            && dep_flags
                .windows(2)
                .any(|w| w[0] == "-framework" && w[1] == "Foundation"),
        "strongly linked framework must not also be emitted weak: {dep_flags:?}"
    );

    // 3. Objective-C target linking a Swift static library dependency STILL emits `/usr/lib/swift`,
    //    and a linked framework carrying transitive SwiftPM deps emits `@loader_path` (matching Xcode 27.2).
    let swift_dep = LinkDepFact {
        module_name: "SwiftHelper".to_string(),
        product_name: "SwiftHelper".to_string(),
        product_type: "com.apple.product-type.library.static".to_string(),
        link_path: None,
        framework_bundle: None,
        is_mergeable: false,
        has_cxx: false,
        has_swift: true,
        has_spm_deps: true,
        is_appex_or_app: false,
        dynamic_export_digest: None,
    };
    let (mixed_flags, _, _) = build_link_flags_and_key_flags_pure(
        &LinkFlagsSpec {
            target: &objc_ext,
            is_dylib: false,
            is_appex: true,
            is_unit_test: false,
            export_dynamic: false,
            bundle_loader: None,
            is_debug: true,
            install_name: None,
            triple: "arm64-apple-ios15.0-simulator",
            filtered_other_ldflags: &[],
            ld_setting_flags: &[],
            product_entry_point: None,
            product_libs: &[],
            linked_deps: &[swift_dep],
            spm_deps: &[],
            all_linked_xcfs: &[],
            has_simulator_entitlements: false,
            llvm_lto: LlvmLtoMode::Off,
        },
        &tc,
    );
    assert!(
        mixed_flags
            .windows(4)
            .any(|w| w[1] == "-rpath" && w[3] == "/usr/lib/swift"),
        "ObjC target linking a Swift dep must keep /usr/lib/swift rpath: {mixed_flags:?}"
    );
    assert!(
        mixed_flags
            .windows(4)
            .any(|w| w[1] == "-rpath" && w[3] == "@loader_path"),
        "target linking a dep with SwiftPM packages must emit @loader_path rpath: {mixed_flags:?}"
    );
}

#[test]
fn toolchain_facts_derives_max_swift_compat_cutoff_and_sandbox_cmd_scrubs_sdkroot() {
    use crate::direct_macos::toolchain::{direct_command_with_sandbox, MacosDirectToolchain};
    use xcloom_core::toolchain::SdkManifest;

    let mut compat = BTreeMap::new();
    compat.insert("5.5".to_string(), "15.0".to_string());
    compat.insert("6.0".to_string(), "26.0".to_string());
    let tc = MacosDirectToolchain {
        developer_dir: PathBuf::from("/Applications/Xcode.app/Contents/Developer"),
        toolchain_usr_dir: PathBuf::from("/usr"),
        platform: ApplePlatform::IosSimulator,
        sdk_path: PathBuf::from("/SDK"),
        sdk_version: "27.2".into(),
        sdk_build_version: "27B52".into(),
        xcode_product_build: "27B52".into(),
        host_os_build: "26A000".into(),
        sdk_manifest: SdkManifest {
            platform: "iphonesimulator".into(),
            canonical_name: "iphonesimulator27.2".into(),
            sdk_version: "27.2".into(),
            sdk_build_version: "27B52".into(),
            dt_xcode: None,
            dt_xcode_build: None,
            xcode_is_beta: false,
            default_deployment_target: "27.2".into(),
            min_deployment_target: Some("15.0".into()),
            max_deployment_target: Some("27.2".into()),
            build_version_platform_id: 7,
            swift_interface_compiler_version: None,
            swift_concurrency_min_target: Some("15.0".into()),
            swift_os_runtime_min_target: None,
            swift_compat_not_needed_starting_in: compat,
        },
        swiftc_bin: PathBuf::from("/usr/bin/swiftc"),
        swift_frontend_bin: None,
        swift_bin: PathBuf::from("/usr/bin/swift"),
        clang_bin: PathBuf::from("/usr/bin/clang"),
        ld_bin: PathBuf::from("/usr/bin/ld"),
        ar_bin: PathBuf::from("/usr/bin/ar"),
        actool_bin: PathBuf::from("/usr/bin/actool"),
        ibtool_bin: None,
        metal_bin: None,
        metallib_bin: None,
        xcstringstool_bin: None,
        momc_bin: None,
        mapc_bin: None,
        intentbuilderc_bin: None,
        coremlc_bin: None,
        scntool_bin: None,
        dsymutil_bin: None,
        lipo_bin: None,
        strip_bin: None,
        appintents_processor_bin: None,
        appintents_nl_processor_bin: None,
        platform_dev_dir: PathBuf::from("/PlatformDev"),
        xctest_agent_bin: None,
        testing_plugin_dir: None,
        swift_version: "Apple Swift version 6.3".into(),
        clang_version: "Apple clang version 17.0".into(),
        frontend_plugin_args: Vec::new(),
    };

    // 1. `ToolchainFacts::from_toolchain` derives max across `swift_compat_not_needed_starting_in`
    //    and `swift_concurrency_min_target` (yielding `26.0`, not `15.0`).
    let facts = ToolchainFacts::from_toolchain(&tc, [0u8; 32], None);
    assert_eq!(facts.swift_concurrency_min_target.as_deref(), Some("26.0"));

    // 2. `direct_command_with_sandbox` explicitly removes inherited `SDKROOT` so dynamic SwiftPM
    //    link commands using `-Xlinker -syslibroot` never inherit an ambient host SDKROOT.
    let cmd = direct_command_with_sandbox(Path::new("/usr/bin/env"), &[], None, &tc, None);
    let envs: Vec<_> = cmd.get_envs().collect();
    assert!(
        envs.iter()
            .any(|(k, v)| *k == std::ffi::OsStr::new("SDKROOT") && v.is_none()),
        "direct_command_with_sandbox must explicitly env_remove SDKROOT, got {envs:?}"
    );
}

#[test]
fn dynamic_spm_swift_vs_clang_only_and_release_loader_path_parity() {
    let tc = recorded_toolchain_facts();
    let base_target = |id: &str, rpath: Option<&str>| {
        let mut bs = BTreeMap::new();
        if let Some(rp) = rpath {
            bs.insert("LD_RUNPATH_SEARCH_PATHS".into(), rp.into());
        }
        ResolvedPbxTarget {
            id: id.into(),
            name: "Mod".into(),
            product_name: "Mod".into(),
            product_type: "com.apple.product-type.framework".into(),
            build_settings: bs,
            ..Default::default()
        }
    };
    let fake_spm = SpmLinkFact {
        key: "pkg::Mod".into(),
        archive_path: Some(super::action_plan::FileExistenceFact {
            path: PathBuf::from("/tmp/libMod.a"),
            exists: true,
        }),
        archive_digest: None,
        dynamic_framework_bundle: None,
        link_dynamic_framework: false,
        force_load: false,
        has_cxx: false,
        linker_frameworks: Vec::new(),
        linker_libraries: Vec::new(),
    };

    // 1. Pure C/ObjC dynamic SPM framework (`SPM_DYN_CLANG_`, Release) uses `-isysroot`, omits
    //    `/usr/lib/swift` and `@loader_path`, and omits `-fobjc-link-runtime` (matching Xcode).
    let clang_t = base_target("SPM_DYN_CLANG_logpkg_ObjCLog", None);
    let (clang_lf, clang_df, _) = build_link_flags_and_key_flags_pure(
        &LinkFlagsSpec {
            target: &clang_t,
            is_dylib: true,
            is_appex: false,
            is_unit_test: false,
            export_dynamic: false,
            bundle_loader: None,
            is_debug: false,
            install_name: Some("@rpath/ObjCLog.framework/ObjCLog"),
            triple: "arm64-apple-ios16.0-simulator",
            filtered_other_ldflags: &[],
            ld_setting_flags: &[],
            product_entry_point: None,
            product_libs: &[],
            linked_deps: &[],
            spm_deps: std::slice::from_ref(&fake_spm),
            all_linked_xcfs: &[],
            has_simulator_entitlements: false,
            llvm_lto: LlvmLtoMode::Off,
        },
        &tc,
    );
    assert!(clang_lf.iter().any(|f| f == "-isysroot"));
    assert!(!clang_lf.iter().any(|f| f == "-syslibroot"));
    assert!(!clang_lf.iter().any(|f| f == "/usr/lib/swift"));
    assert!(!clang_lf.iter().any(|f| f == "@loader_path"));
    assert!(!clang_df.iter().any(|f| f == "-fobjc-link-runtime"));

    // 2. Swift dynamic SPM framework (`SPM_DYN_SWIFT_`) uses `-syslibroot` and keeps
    //    `/usr/lib/swift` even on iOS 16.0, omitting `@loader_path` when Release / leaf module.
    let swift_t = base_target("SPM_DYN_SWIFT_corepkg_Core", None);
    let (swift_lf, swift_df, _) = build_link_flags_and_key_flags_pure(
        &LinkFlagsSpec {
            target: &swift_t,
            is_dylib: true,
            is_appex: false,
            is_unit_test: false,
            export_dynamic: false,
            bundle_loader: None,
            is_debug: false,
            install_name: Some("@rpath/Core.framework/Core"),
            triple: "arm64-apple-ios16.0-simulator",
            filtered_other_ldflags: &[],
            ld_setting_flags: &[],
            product_entry_point: None,
            product_libs: &[],
            linked_deps: &[],
            spm_deps: std::slice::from_ref(&fake_spm),
            all_linked_xcfs: &[],
            has_simulator_entitlements: false,
            llvm_lto: LlvmLtoMode::Off,
        },
        &tc,
    );
    assert!(swift_lf.iter().any(|f| f == "-syslibroot"));
    assert!(swift_lf.iter().any(|f| f == "/usr/lib/swift"));
    assert!(!swift_lf.iter().any(|f| f == "@loader_path"));
    assert!(swift_df.iter().any(|f| f == "-fobjc-link-runtime"));

    // 3. Non-SPM consumer emits `@loader_path` for SPM deps in Debug, and omits it in Release.
    let app_t = base_target("APP", Some("@executable_path/Frameworks"));
    let (dbg_lf, _, _) = build_link_flags_and_key_flags_pure(
        &LinkFlagsSpec {
            target: &app_t,
            is_dylib: false,
            is_appex: false,
            is_unit_test: false,
            export_dynamic: false,
            bundle_loader: None,
            is_debug: true,
            install_name: None,
            triple: "arm64-apple-ios16.0-simulator",
            filtered_other_ldflags: &[],
            ld_setting_flags: &[],
            product_entry_point: None,
            product_libs: &[],
            linked_deps: &[],
            spm_deps: std::slice::from_ref(&fake_spm),
            all_linked_xcfs: &[],
            has_simulator_entitlements: false,
            llvm_lto: LlvmLtoMode::Off,
        },
        &tc,
    );
    let (rel_lf, _, _) = build_link_flags_and_key_flags_pure(
        &LinkFlagsSpec {
            target: &app_t,
            is_dylib: false,
            is_appex: false,
            is_unit_test: false,
            export_dynamic: false,
            bundle_loader: None,
            is_debug: false,
            install_name: None,
            triple: "arm64-apple-ios16.0-simulator",
            filtered_other_ldflags: &[],
            ld_setting_flags: &[],
            product_entry_point: None,
            product_libs: &[],
            linked_deps: &[],
            spm_deps: std::slice::from_ref(&fake_spm),
            all_linked_xcfs: &[],
            has_simulator_entitlements: false,
            llvm_lto: LlvmLtoMode::Off,
        },
        &tc,
    );
    assert!(dbg_lf.iter().any(|f| f == "@loader_path"));
    assert!(!rel_lf.iter().any(|f| f == "@loader_path"));

    // 4. Dynamic SPM framework linking a dynamic `.xcframework` omits `@executable_path/Frameworks`
    //    in `dep_link_flags` (matching Xcode 27.2's `["/usr/lib/swift", "@loader_path"]`).
    let dyn_xcf = crate::xcframework::ResolvedXcFrameworkSlice {
        xcframework_dir: PathBuf::from("/tmp/ogg.xcframework"),
        xcframework_name: "ogg".into(),
        info: crate::xcframework::XcFrameworkSliceInfo {
            library_identifier: "ios-arm64-simulator".into(),
            library_path: "ogg.framework".into(),
            binary_path: None,
            headers_path: None,
            bitcode_symbol_maps_path: None,
            debug_symbols_path: None,
            supported_platform: "ios".into(),
            supported_platform_variant: Some("simulator".into()),
            supported_architectures: vec!["arm64".into()],
        },
        slice_dir: PathBuf::from("/tmp/ogg.xcframework/ios-arm64-simulator"),
        library_path: PathBuf::from("/tmp/ogg.xcframework/ios-arm64-simulator/ogg.framework"),
        binary_path: PathBuf::from("/tmp/ogg.xcframework/ios-arm64-simulator/ogg.framework/ogg"),
        binary_rel_in_framework: Some(PathBuf::from("ogg")),
        framework_name: Some("ogg".into()),
        headers_dir: None,
        modulemap_path: None,
        swiftmodule_search_dir: None,
        companion_bundles: Vec::new(),
        linkage: crate::xcframework::XcFrameworkLinkage::DynamicFramework,
    };
    let (_, xcf_df, _) = build_link_flags_and_key_flags_pure(
        &LinkFlagsSpec {
            target: &swift_t,
            is_dylib: true,
            is_appex: false,
            is_unit_test: false,
            export_dynamic: false,
            bundle_loader: None,
            is_debug: true,
            install_name: Some("@rpath/AudioStreaming.framework/AudioStreaming"),
            triple: "arm64-apple-ios16.0-simulator",
            filtered_other_ldflags: &[],
            ld_setting_flags: &[],
            product_entry_point: None,
            product_libs: &[],
            linked_deps: &[],
            spm_deps: &[],
            all_linked_xcfs: &[&dyn_xcf],
            has_simulator_entitlements: false,
            llvm_lto: LlvmLtoMode::Off,
        },
        &tc,
    );
    assert!(
        !xcf_df.iter().any(|f| f == "@executable_path/Frameworks"),
        "dynamic SPM framework must not inherit @executable_path/Frameworks from dynamic xcframework: {xcf_df:?}"
    );
    assert!(
        xcf_df
            .windows(2)
            .any(|w| w[0] == "-framework" && w[1] == "ogg"),
        "dynamic SPM framework must still link -framework ogg: {xcf_df:?}"
    );

    // 5. Search-path-only transitive dynamic SPM entry (`link_dynamic_framework: false`, no archive)
    //    adds `-F <PackageFrameworks>` without `-framework` and without forcing `@loader_path` or
    //    `-fobjc-link-runtime` on an otherwise non-Swift/non-SPM target.
    let search_only_spm = SpmLinkFact {
        key: "transitive-dyn-fw::hakit::HAKit".into(),
        archive_path: None,
        archive_digest: None,
        dynamic_framework_bundle: Some(PathBuf::from("/work/PackageFrameworks/HAKit.framework")),
        link_dynamic_framework: false,
        force_load: false,
        has_cxx: false,
        linker_frameworks: Vec::new(),
        linker_libraries: Vec::new(),
    };
    let (so_lf, so_df, _) = build_link_flags_and_key_flags_pure(
        &LinkFlagsSpec {
            target: &app_t,
            is_dylib: false,
            is_appex: false,
            is_unit_test: false,
            export_dynamic: false,
            bundle_loader: None,
            is_debug: true,
            install_name: None,
            triple: "arm64-apple-ios16.0-simulator",
            filtered_other_ldflags: &[],
            ld_setting_flags: &[],
            product_entry_point: None,
            product_libs: &[],
            linked_deps: &[],
            spm_deps: std::slice::from_ref(&search_only_spm),
            all_linked_xcfs: &[],
            has_simulator_entitlements: false,
            llvm_lto: LlvmLtoMode::Off,
        },
        &tc,
    );
    assert!(!so_lf.iter().any(|f| f == "@loader_path"));
    assert!(!so_df.iter().any(|f| f == "-fobjc-link-runtime"));
    let so_args = build_link_clang_args_pure(&LinkClangArgsSpec {
        target: &app_t,
        is_debug: true,
        object_files: &[],
        spm_deps: std::slice::from_ref(&search_only_spm),
        linked_deps: &[],
        link_flags: &so_lf,
        dep_link_flags: &so_df,
        output_path: Path::new("/work/App"),
        sim_ent_paths: None,
        llvm_lto: LlvmLtoMode::Off,
        lto_obj_path: None,
        lto_cache_dir: None,
    });
    assert!(so_args
        .windows(2)
        .any(|w| w[0] == "-F" && w[1] == "/work/PackageFrameworks"));
    assert!(!so_args
        .windows(2)
        .any(|w| w[0] == "-framework" && w[1] == "HAKit"));
}

#[test]
fn xcodegen_app_and_appex_presets_flow_rpaths_into_link_flags_while_bare_pbx_stays_empty() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    for rel in ["App/App.swift", "Kit/Kit.swift", "Ext/Ext.swift"] {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, "import Foundation\n").unwrap();
    }
    let yml = r#"
name: RpathFlow
options:
  bundleIdPrefix: io.xcloom.rpathflow
targets:
  Kit:
    type: framework
    platform: iOS
    deploymentTarget: "16.0"
    sources: [Kit]
  Ext:
    type: app-extension
    platform: iOS
    deploymentTarget: "16.0"
    sources: [Ext]
    dependencies:
      - target: Kit
  App:
    type: application
    platform: iOS
    deploymentTarget: "16.0"
    sources: [App]
    dependencies:
      - target: Kit
      - target: Ext
"#;
    let plan = crate::xcodegen::parse_xcodegen_str(
        yml,
        root,
        &root.join("project.yml"),
        "Debug",
        Some("18.2"),
    )
    .unwrap();
    let app = plan.targets.iter().find(|t| t.name == "App").unwrap();
    let ext = plan.targets.iter().find(|t| t.name == "Ext").unwrap();
    let tc = recorded_toolchain_facts();
    let collect_rpaths = |target: &ResolvedPbxTarget, is_appex: bool| -> Vec<String> {
        let (lf, df, _) = build_link_flags_and_key_flags_pure(
            &LinkFlagsSpec {
                target,
                is_dylib: false,
                is_appex,
                is_unit_test: false,
                export_dynamic: false,
                bundle_loader: None,
                is_debug: true,
                install_name: None,
                triple: "arm64-apple-ios16.0-simulator",
                filtered_other_ldflags: &[],
                ld_setting_flags: &[],
                product_entry_point: None,
                product_libs: &[],
                linked_deps: &[],
                spm_deps: &[],
                all_linked_xcfs: &[],
                has_simulator_entitlements: false,
                llvm_lto: LlvmLtoMode::Off,
            },
            &tc,
        );
        lf.into_iter()
            .chain(df)
            .collect::<Vec<_>>()
            .windows(4)
            .filter(|w| w[0] == "-Xlinker" && w[1] == "-rpath" && w[2] == "-Xlinker")
            .map(|w| w[3].clone())
            .collect()
    };
    let app_rpaths = collect_rpaths(app, false);
    assert!(
        app_rpaths.contains(&"@executable_path/Frameworks".to_string()),
        "XcodeGen app must link with @executable_path/Frameworks rpath: {app_rpaths:?}"
    );
    let ext_rpaths = collect_rpaths(ext, true);
    assert!(
        ext_rpaths.contains(&"@executable_path/Frameworks".to_string())
            && ext_rpaths.contains(&"@executable_path/../../Frameworks".to_string()),
        "XcodeGen appex must link with both app and host-app Frameworks rpaths: {ext_rpaths:?}"
    );
    let bare_pbx_app = minimal_pbx_target("BarePbx", "com.apple.product-type.application", &[]);
    assert!(
        !collect_rpaths(&bare_pbx_app, false).contains(&"@executable_path/Frameworks".to_string()),
        ".xcodeproj target with unset LD_RUNPATH_SEARCH_PATHS must still omit synthesized rpath"
    );
}
