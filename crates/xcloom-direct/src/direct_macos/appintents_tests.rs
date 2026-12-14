use super::*;

#[test]
fn resolve_appintents_source_entries_uses_explicit_compile_cwd_and_strips_source_root() {
    let td = tempfile::tempdir().unwrap();
    let src_root = td.path().join("repo");
    let inc_dir = td.path().join("inc");
    let dot_src = inc_dir.join(".src");
    fs::create_dir_all(src_root.join("App/Donut")).unwrap();
    fs::create_dir_all(dot_src.join("App/Donut")).unwrap();

    let shadow_src = dot_src.join("App/Donut/ShowTopDonutsIntent.swift");
    let repo_src = src_root.join("App/Donut/OtherIntent.swift");
    fs::write(&shadow_src, b"import AppIntents\n").unwrap();
    fs::write(&repo_src, b"import AppIntents\n").unwrap();

    let srcs = [shadow_src, repo_src];
    let entries = resolve_appintents_source_entries(&dot_src, &src_root, &srcs);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].0, "App/Donut/OtherIntent.swift");
    assert_eq!(entries[1].0, "App/Donut/ShowTopDonutsIntent.swift");
}

#[test]
fn appintents_tool_command_sets_swift_deterministic_hashing() {
    let td = tempfile::tempdir().unwrap();
    let tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
    let bin = td.path().join("appintentsnltrainingprocessor");
    let args = vec!["--archive-ssu-assets".to_string()];
    let cmd = build_appintents_tool_command(&bin, &args, Some(td.path()), &tc, None);
    let envs: std::collections::BTreeMap<String, Option<String>> = cmd
        .get_envs()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.map(|val| val.to_string_lossy().into_owned()),
            )
        })
        .collect();
    assert_eq!(
        envs.get("SWIFT_DETERMINISTIC_HASHING")
            .and_then(Option::as_deref),
        Some("1"),
        "AppIntents processor command must set SWIFT_DETERMINISTIC_HASHING=1: {envs:?}"
    );
    assert_eq!(
        envs.get("DEVELOPER_DIR").and_then(Option::as_deref),
        Some(tc.developer_dir.to_string_lossy().as_ref())
    );
    assert_eq!(envs.get("SDKROOT"), Some(&None));
}

#[test]
fn collect_static_appintents_metadata_files_includes_static_spm_and_excludes_dynamic_frameworks() {
    let td = tempfile::tempdir().unwrap();
    let static_dir = td.path().join("pkg_WidgetsCore");
    fs::create_dir_all(static_dir.join("Metadata.appintents")).unwrap();
    let static_meta = static_dir.join("Metadata.appintents/extract.actionsdata");
    fs::write(&static_meta, br#"{"entities":{}}"#).unwrap();

    let dyn_dir = td.path().join("pkg_DynLib");
    fs::create_dir_all(dyn_dir.join("Metadata.appintents")).unwrap();
    fs::write(
        dyn_dir.join("Metadata.appintents/extract.actionsdata"),
        br#"{"entities":{}}"#,
    )
    .unwrap();
    let dyn_fw = dyn_dir.join("DynLib.framework");
    fs::create_dir_all(&dyn_fw).unwrap();

    let empty_dir = td.path().join("pkg_NoIntents");
    fs::create_dir_all(&empty_dir).unwrap();

    let make_spm = |name: &str, dir: &Path, dyn_bundle: Option<PathBuf>| BuiltDirectSpmTarget {
        key: name.to_string(),
        module_name: name.to_string(),
        archive_path: Some(dir.join(format!("lib{name}.a"))),
        dynamic_framework_bundle: dyn_bundle,
        ..Default::default()
    };

    let spm_deps = vec![
        make_spm("WidgetsCore", &static_dir, None),
        make_spm("DynLib", &dyn_dir, Some(dyn_fw)),
        make_spm("NoIntents", &empty_dir, None),
    ];
    let found = collect_static_appintents_metadata_files(&spm_deps, None);
    assert_eq!(found, vec![static_meta]);
}

#[cfg(unix)]
#[test]
fn extract_appintents_forwards_static_metadata_file_list_when_host_has_no_own_consts() {
    use std::os::unix::fs::PermissionsExt;

    let td = tempfile::tempdir().unwrap();
    let mock_bin = td.path().join("mock-appintentsmetadataprocessor");
    let log_path = td.path().join("invocations.log");
    fs::write(
        &mock_bin,
        format!(
            "#!/bin/sh\n\
             set -eu\n\
             out=\"\"\n\
             static_list=\"\"\n\
             while [ $# -gt 0 ]; do\n\
               case \"$1\" in\n\
                 --output) out=\"$2\"; shift 2 ;;\n\
                 --static-metadata-file-list) static_list=\"$2\"; shift 2 ;;\n\
                 *) shift ;;\n\
               esac\n\
             done\n\
             printf 'static_list=%s\\n' \"$(cat \"$static_list\")\" >> \"{}\"\n\
             mkdir -p \"$out/Metadata.appintents\"\n\
             cp \"$(head -n 1 \"$static_list\")\" \"$out/Metadata.appintents/extract.actionsdata\"\n\
             printf '{{\"version\":1}}' > \"$out/Metadata.appintents/version.json\"\n",
            log_path.display()
        ),
    )
    .unwrap();
    let mut perms = fs::metadata(&mock_bin).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&mock_bin, perms).unwrap();

    let mut tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
    tc.appintents_processor_bin = Some(mock_bin);
    tc.appintents_nl_processor_bin = None;

    let cache_dir = td.path().join("cache");
    let mod_cache = td.path().join("modcache");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&mod_cache).unwrap();
    let stat_cache = StatHashCache::in_memory();
    let hdr_dir_cache = std::sync::Mutex::new(BTreeMap::new());
    let counters = super::super::keys::CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_dir_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };

    let spm_meta_dir = td
        .path()
        .join("local-spm/pkg_WidgetsCore/Metadata.appintents");
    fs::create_dir_all(&spm_meta_dir).unwrap();
    let static_meta = spm_meta_dir.join("extract.actionsdata");
    fs::write(&static_meta, br#"{"entities":{"SiteEntity":{}}}"#).unwrap();

    let host_bin = td.path().join("HostApp");
    fs::write(&host_bin, b"macho").unwrap();
    let dest_res = td.path().join("HostApp.app");
    fs::create_dir_all(&dest_res).unwrap();

    let spec = AppIntentsExtractSpec {
        target_name: "HostApp",
        module_name: "HostApp",
        bundle_id: Some("com.example.host"),
        info_plist_path: None,
        is_debug: true,
        min_os: "18.0",
        triple: "arm64-apple-ios18.0-simulator",
        source_root: td.path(),
        compile_cwd: td.path(),
        swift_sources: &[],
        const_values_files: &[],
        static_metadata_files: std::slice::from_ref(&static_meta),
        binary_file: &host_bin,
        dest_resources_dir: &dest_res,
    };

    let key1 = extract_appintents_metadata_cached(&spec, &ctx)
        .unwrap()
        .expect("static metadata alone must produce Metadata.appintents");
    assert!(dest_res
        .join("Metadata.appintents/extract.actionsdata")
        .is_file());
    assert!(dest_res.join("Metadata.appintents/version.json").is_file());
    let logged = fs::read_to_string(&log_path).unwrap();
    assert_eq!(logged.lines().count(), 1);
    assert!(
        logged.contains(&static_meta.display().to_string()),
        "{logged}"
    );

    // Second run with identical static metadata hits CAS without re-invoking processor.
    let key2 = extract_appintents_metadata_cached(&spec, &ctx)
        .unwrap()
        .expect("cached hit");
    assert_eq!(key1, key2);
    assert_eq!(fs::read_to_string(&log_path).unwrap().lines().count(), 1);

    // Updating static metadata invalidates CAS and re-runs extraction.
    fs::write(
        &static_meta,
        br#"{"entities":{"SiteEntity":{},"NewEntity":{}}}"#,
    )
    .unwrap();
    let key3 = extract_appintents_metadata_cached(&spec, &ctx)
        .unwrap()
        .expect("updated static metadata");
    assert_ne!(key1, key3);
    assert_eq!(fs::read_to_string(&log_path).unwrap().lines().count(), 2);
}

#[test]
fn extract_static_library_appintents_metadata_fails_on_missing_consts_or_processor() {
    let td = tempfile::tempdir().unwrap();
    let cache_dir = td.path().join("cache");
    let mod_cache = td.path().join("modcache");
    let out_dir = td.path().join("out");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&mod_cache).unwrap();
    fs::create_dir_all(&out_dir).unwrap();
    let archive = td.path().join("libIntentsCore.a");
    fs::write(&archive, b"!<arch>\n").unwrap();

    let mut tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
    tc.appintents_processor_bin = Some(td.path().join("mock-processor"));
    let stat_cache = StatHashCache::in_memory();
    let hdr_dir_cache = std::sync::Mutex::new(BTreeMap::new());
    let counters = super::super::keys::CasCounters::default();

    // 1. Missing `.swiftconstvalues` file must return Err instead of silently succeeding.
    let missing_const = td.path().join("Missing.swiftconstvalues");
    let spec_missing = StaticLibraryAppIntentsSpec {
        module_name: "IntentsCore",
        min_os: "18.0",
        triple: "arm64-apple-ios18.0-simulator",
        source_root: None,
        compile_cwd: td.path(),
        swift_sources: &[],
        const_values_files: std::slice::from_ref(&missing_const),
        archive_file: &archive,
        out_dir: &out_dir,
    };
    let ctx_with_proc = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_dir_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };
    let err_missing = extract_static_library_appintents_metadata(&spec_missing, &ctx_with_proc)
        .expect_err("missing .swiftconstvalues file must return Err");
    assert!(
        err_missing
            .to_string()
            .contains("missing expected AppIntents .swiftconstvalues"),
        "unexpected error: {err_missing:#}"
    );

    // 2. Existing `.swiftconstvalues` with missing `appintentsmetadataprocessor` must fail closed
    //    with `DirectUnsupportedError` instead of silently dropping static metadata.
    let real_const = td.path().join("Intent.swiftconstvalues");
    fs::write(&real_const, b"[]").unwrap();
    tc.appintents_processor_bin = None;
    let ctx_no_proc = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_dir_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };
    let spec_no_proc = StaticLibraryAppIntentsSpec {
        module_name: "IntentsCore",
        min_os: "18.0",
        triple: "arm64-apple-ios18.0-simulator",
        source_root: None,
        compile_cwd: td.path(),
        swift_sources: &[],
        const_values_files: std::slice::from_ref(&real_const),
        archive_file: &archive,
        out_dir: &out_dir,
    };
    let err_no_proc = extract_static_library_appintents_metadata(&spec_no_proc, &ctx_no_proc)
        .expect_err("missing appintentsmetadataprocessor must return DirectUnsupportedError");
    assert!(
        err_no_proc
            .downcast_ref::<crate::unsupported::DirectUnsupportedError>()
            .is_some(),
        "expected DirectUnsupportedError, got: {err_no_proc:#}"
    );
}

#[test]
fn spm_target_compile_fails_closed_when_appintents_used_and_processor_missing() {
    use crate::direct_macos::core_budget::CoreBudget;
    use crate::direct_macos::spm_build::SpmTargetProfile;
    use crate::direct_macos::spm_target::{
        compile_single_spm_target_pipelined, SpmSingleTargetSpec,
    };
    use crate::direct_macos::swift_settings::SpmTestability;
    use crate::direct_macos::toolchain::{LlvmLtoMode, SpmBuildTuning};
    use crate::pbxproj_build::{PbxSourceFile, SourceLanguage};
    use crate::spm_graph::{FullSpmGraph, ResolvedSpmTarget, SpmTargetType};

    let td = tempfile::tempdir().unwrap();
    let pkg_root = td.path().join("Pkg");
    let src_dir = pkg_root.join("Sources/IntentsKit");
    fs::create_dir_all(&src_dir).unwrap();
    let intent_swift = src_dir.join("MyIntent.swift");
    fs::write(
        &intent_swift,
        "import AppIntents\npublic struct MyIntent: AppIntent { public static let title: LocalizedStringResource = \"Go\" }\n",
    )
    .unwrap();

    let mut tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
    tc.appintents_processor_bin = None;
    let tc_domain = [0xABu8; 32];
    let cache_dir = td.path().join("cache");
    let mod_cache = td.path().join("modcache");
    let work_root = td.path().join("work");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&mod_cache).unwrap();
    fs::create_dir_all(&work_root).unwrap();

    let stat_cache = StatHashCache::in_memory();
    let hdr_dir_cache = std::sync::Mutex::new(BTreeMap::new());
    let budget = CoreBudget::new(2);
    let counters = super::super::keys::CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: Some(&tc_domain),
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mod_cache,
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_dir_cache,
        budget: Some(&budget),
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };

    let spec = ResolvedSpmTarget {
        key: "pkg::IntentsKit".into(),
        package_name: "Pkg".into(),
        package_identity: "pkg".into(),
        package_root: pkg_root,
        name: "IntentsKit".into(),
        module_name: "IntentsKit".into(),
        target_type: SpmTargetType::Regular,
        target_dir: src_dir,
        public_headers_dir: None,
        sources: vec![PbxSourceFile {
            path: intent_swift,
            language: SourceLanguage::Swift,
            compiler_flags: Vec::new(),
        }],
        resources: Vec::new(),
        copy_resources: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        dependency_keys: Vec::new(),
        has_unrepresented_host_deps: false,
        plugin_usages: Vec::new(),
        swift_language_mode: "5".into(),
        deployment_target: None,
        package_access: false,
        swift_flags: Vec::new(),
        c_flags: Vec::new(),
        cxx_flags: Vec::new(),
        c_language_standard: None,
        cxx_language_standard: None,
        linker_frameworks: Vec::new(),
        linker_libraries: Vec::new(),
        binary_xcframework_path: None,
        system_modulemap_path: None,
        header_search_dirs: Vec::new(),
    };
    let graph = FullSpmGraph::default();
    let tuning = SpmBuildTuning {
        arch: "arm64".into(),
        swift_opt_flag: "-Onone".into(),
        clang_opt_flag: "-O0".into(),
        testability: SpmTestability::Disabled,
        use_wholemodule: false,
        llvm_lto: LlvmLtoMode::Off,
        swift_lto: LlvmLtoMode::Off,
        hot_ready: false,
        explicit_hot_ready: false,
        generate_dsyms: false,
    };
    let req = SpmSingleTargetSpec {
        spec: &spec,
        graph: &graph,
        dep_arts: &[],
        declared_dep_arts: &[],
        source_root: td.path(),
        work_root: &work_root,
        min_os: "18.0",
        triple: "arm64-apple-ios18.0-simulator",
        is_debug: true,
        tuning: &tuning,
        is_spm_leaf: true,
        is_external_pkg: false,
        allow_untrusted_plugins: false,
        host_plugin_flags: &[],
        priority_boost: false,
        emit_module_doc_and_source_info: false,
    };
    let mut prof = SpmTargetProfile::default();
    let err = compile_single_spm_target_pipelined(&req, &ctx, &mut prof, |_| {}).expect_err(
        "SPM target importing AppIntents without appintentsmetadataprocessor must fail closed",
    );
    assert!(
        err.downcast_ref::<crate::unsupported::DirectUnsupportedError>()
            .is_some(),
        "expected DirectUnsupportedError, got: {err:#}"
    );
    assert!(
        err.to_string().contains("appintentsmetadataprocessor"),
        "unexpected error: {err:#}"
    );
}
