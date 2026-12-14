use super::*;
use crate::direct_macos::keys::CasCounters;
use crate::direct_macos::toolchain::MacosDirectToolchain;
use crate::spm_graph::StatHashCache;
use plist::Dictionary;
use xcloom_core::toolchain::SdkManifest;

fn stub_coreml_target(
    model_path: PathBuf,
    sources: Vec<PbxSourceFile>,
    codegen_language: Option<&str>,
) -> ResolvedPbxTarget {
    let mut build_settings = BTreeMap::new();
    build_settings.insert("SWIFT_VERSION".into(), "5.0".into());
    if let Some(lang) = codegen_language {
        build_settings.insert("COREML_CODEGEN_LANGUAGE".into(), lang.into());
    }
    ResolvedPbxTarget {
        id: "T_COREML".into(),
        name: "Demo".into(),
        product_name: "Demo".into(),
        module_name: "Demo".into(),
        product_type: "com.apple.product-type.application".into(),
        bundle_id: "io.xcloom.demo".into(),
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        deployment_target: "17.0".into(),
        explicit_deployment_target: Some("17.0".into()),
        infoplist_file: None,
        info_plist_properties: Dictionary::new(),
        generate_infoplist: true,
        code_sign_entitlements: None,
        inline_entitlements: None,
        bridging_header: None,
        public_headers: Vec::new(),
        private_headers: Vec::new(),
        project_headers: Vec::new(),
        prefix_header: None,
        modulemap_file: None,
        sources,
        header_search_dirs: Vec::new(),
        resources: Vec::new(),
        interface_builder_files: Vec::new(),
        metal_sources: Vec::new(),
        icon_bundles: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        intent_definitions: Vec::new(),
        ml_models: vec![model_path],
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
fn scntool_tmp_paths_include_pid_and_unique_nonce() {
    let p = Path::new("/tmp/assets/hero.dae");
    let a = unique_scntool_tmp_path(p);
    let b = unique_scntool_tmp_path(p);
    assert_ne!(a, b);
    assert_eq!(a.parent(), p.parent());
    let name = a.file_name().unwrap().to_string_lossy();
    assert!(name.contains(&std::process::id().to_string()));
    assert!(name.ends_with(".scn.tmp"));
}

#[test]
fn coreml_codegen_mode_resolves_explicit_and_automatic_values() {
    let swift_src = vec![PbxSourceFile {
        path: PathBuf::from("App.swift"),
        language: SourceLanguage::Swift,
        compiler_flags: Vec::new(),
    }];
    let objc_src = vec![PbxSourceFile {
        path: PathBuf::from("App.m"),
        language: SourceLanguage::ObjC,
        compiler_flags: Vec::new(),
    }];

    for none_val in ["None", "none", "  NONE  ", "\"None\"", "$(inherited) None"] {
        let t = stub_coreml_target(
            PathBuf::from("Model.mlmodel"),
            swift_src.clone(),
            Some(none_val),
        );
        assert_eq!(
            codegen_mode(&t, "COREML_CODEGEN_LANGUAGE").unwrap(),
            CodegenMode::None,
            "expected None for {none_val:?}"
        );
    }

    let explicit_swift_on_objc = stub_coreml_target(
        PathBuf::from("Model.mlmodel"),
        objc_src.clone(),
        Some("Swift"),
    );
    assert_eq!(
        codegen_mode(&explicit_swift_on_objc, "COREML_CODEGEN_LANGUAGE").unwrap(),
        CodegenMode::Swift
    );

    let auto_swift =
        stub_coreml_target(PathBuf::from("Model.mlmodel"), swift_src, Some("Automatic"));
    assert_eq!(
        codegen_mode(&auto_swift, "COREML_CODEGEN_LANGUAGE").unwrap(),
        CodegenMode::Swift
    );

    let auto_objc = stub_coreml_target(PathBuf::from("Model.mlmodel"), objc_src, None);
    assert_eq!(
        codegen_mode(&auto_objc, "COREML_CODEGEN_LANGUAGE").unwrap(),
        CodegenMode::ObjectiveC
    );
}

#[test]
fn compile_coreml_models_none_skips_generate_and_isolates_cas_from_swift() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let cache = td.path().join("cache");
    let dev = td.path().join("Developer");
    fs::create_dir_all(repo.join("Models")).unwrap();
    fs::create_dir_all(&cache).unwrap();

    let model_path = repo.join("Models/FilmGrain.mlmodel");
    fs::write(&model_path, b"dummy-mlmodel-bytes").unwrap();

    let log_file = td.path().join("coremlc.log");
    let mock_coremlc = dev.join("usr/bin/coremlc");
    let script = format!(
        r#"#!/bin/sh
set -eu
echo "$*" >> "{}"
subcmd="$1"
input="$2"
outdir="$3"
base=$(basename "$input")
stem="${{base%.*}}"
mkdir -p "$outdir"
case "$subcmd" in
  compile)
    mkdir -p "$outdir/${{stem}}.mlmodelc"
    printf 'compiled:%s\n' "$stem" > "$outdir/${{stem}}.mlmodelc/model.mil"
    ;;
  generate)
    cat > "$outdir/${{stem}}.swift" <<SWIFT
import CoreML
public final class ${{stem}} {{}}
SWIFT
    ;;
  *)
    echo "unexpected subcmd: $subcmd" >&2
    exit 1
    ;;
esac
"#,
        log_file.display()
    );
    xcloom_test_support::write_cached_stub_script(&mock_coremlc, &script);

    let tc = MacosDirectToolchain {
        developer_dir: dev.clone(),
        toolchain_usr_dir: dev.join("Toolchains/XcodeDefault.xctoolchain/usr"),
        platform: ApplePlatform::IosSimulator,
        sdk_path: td.path().join("SDK"),
        sdk_version: "18.0".into(),
        sdk_build_version: "22A1".into(),
        xcode_product_build: "17A1".into(),
        host_os_build: "25A1".into(),
        sdk_manifest: SdkManifest {
            platform: "iphonesimulator".into(),
            canonical_name: "iphonesimulator18.0".into(),
            sdk_version: "18.0".into(),
            sdk_build_version: "22A1".into(),
            dt_xcode: None,
            dt_xcode_build: None,
            xcode_is_beta: false,
            default_deployment_target: "18.0".into(),
            min_deployment_target: Some("12.0".into()),
            max_deployment_target: None,
            build_version_platform_id: 7,
            swift_interface_compiler_version: None,
            swift_concurrency_min_target: None,
            swift_os_runtime_min_target: None,
            swift_compat_not_needed_starting_in: BTreeMap::new(),
        },
        swiftc_bin: PathBuf::from("/usr/bin/true"),
        swift_frontend_bin: None,
        swift_bin: PathBuf::from("/usr/bin/true"),
        clang_bin: PathBuf::from("/usr/bin/true"),
        ld_bin: PathBuf::from("/usr/bin/true"),
        ar_bin: PathBuf::from("/usr/bin/true"),
        actool_bin: PathBuf::from("/usr/bin/true"),
        ibtool_bin: None,
        metal_bin: None,
        metallib_bin: None,
        xcstringstool_bin: None,
        momc_bin: None,
        mapc_bin: None,
        intentbuilderc_bin: None,
        coremlc_bin: Some(mock_coremlc),
        scntool_bin: None,
        dsymutil_bin: None,
        lipo_bin: None,
        strip_bin: None,
        appintents_processor_bin: None,
        appintents_nl_processor_bin: None,
        platform_dev_dir: td.path().join("PlatDev"),
        xctest_agent_bin: None,
        testing_plugin_dir: None,
        swift_version: "6.0".into(),
        clang_version: "16.0".into(),
        frontend_plugin_args: Vec::new(),
    };
    let stat_cache = StatHashCache::in_memory();
    let hdr_cache = std::sync::Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cache,
        global_cache_dir: None,
        shared_module_cache: td.path(),
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };
    let swift_sources = vec![PbxSourceFile {
        path: repo.join("App.swift"),
        language: SourceLanguage::Swift,
        compiler_flags: Vec::new(),
    }];

    // 1. COREML_CODEGEN_LANGUAGE = None -> runs `coremlc compile` ONLY, never `generate`.
    let mut target = stub_coreml_target(model_path, swift_sources, Some("None"));
    let bundle_none = td.path().join("bundle_none");
    let (gen_none, compiled_none) =
        compile_coreml_models_to_cas(&target, &repo, "17.0", &ctx).unwrap();
    assert!(
        gen_none.swift_files.is_empty()
            && gen_none.objc_m_files.is_empty()
            && gen_none.objc_header_dirs.is_empty(),
        "COREML_CODEGEN_LANGUAGE=None must produce zero generated sources: {gen_none:?}"
    );
    let compiled_none_dir = compiled_none.expect("compiled CAS dir must be returned");
    assert!(compiled_none_dir
        .join("FilmGrain.mlmodelc/model.mil")
        .is_file());
    let cached_none =
        compile_coreml_models_cached(&target, &repo, "17.0", Some(&bundle_none), &ctx).unwrap();
    assert!(cached_none.swift_files.is_empty());
    assert_eq!(
        fs::read_to_string(bundle_none.join("FilmGrain.mlmodelc/model.mil")).unwrap(),
        "compiled:FilmGrain\n"
    );
    let log_after_none = fs::read_to_string(&log_file).unwrap();
    let lines_after_none: Vec<&str> = log_after_none.lines().collect();
    assert_eq!(
        lines_after_none.len(),
        1,
        "expected exactly 1 coremlc invocation (compile only), got: {lines_after_none:?}"
    );
    assert!(lines_after_none[0].starts_with("compile "));
    assert!(
        !log_after_none.contains("generate "),
        "coremlc generate must NEVER run when COREML_CODEGEN_LANGUAGE=None: {log_after_none}"
    );

    // 2. Lowercase/trimmed `" none "` hits the exact same `None` CAS entry with 0 extra runs.
    target
        .build_settings
        .insert("COREML_CODEGEN_LANGUAGE".into(), " none ".into());
    let bundle_none_hit = td.path().join("bundle_none_hit");
    let cached_none_hit =
        compile_coreml_models_cached(&target, &repo, "17.0", Some(&bundle_none_hit), &ctx).unwrap();
    assert!(cached_none_hit.swift_files.is_empty());
    assert!(bundle_none_hit
        .join("FilmGrain.mlmodelc/model.mil")
        .is_file());
    assert_eq!(fs::read_to_string(&log_file).unwrap().lines().count(), 1);

    // 3. Switching to Swift MUST use a distinct CAS entry and invoke both compile + generate.
    target
        .build_settings
        .insert("COREML_CODEGEN_LANGUAGE".into(), "Swift".into());
    let bundle_swift = td.path().join("bundle_swift");
    let (gen_swift, compiled_swift) =
        compile_coreml_models_to_cas(&target, &repo, "17.0", &ctx).unwrap();
    let compiled_swift_dir = compiled_swift.expect("compiled CAS dir for Swift");
    assert_ne!(
        compiled_none_dir, compiled_swift_dir,
        "None and Swift COREML_CODEGEN_LANGUAGE must hash to distinct CAS entries"
    );
    assert_eq!(gen_swift.swift_files.len(), 1);
    assert_eq!(
        gen_swift.swift_files[0]
            .file_name()
            .and_then(|s| s.to_str()),
        Some("FilmGrain.swift")
    );
    let cached_swift =
        compile_coreml_models_cached(&target, &repo, "17.0", Some(&bundle_swift), &ctx).unwrap();
    assert_eq!(cached_swift.swift_files.len(), 1);
    assert!(cached_swift.swift_files[0].is_file());
    assert!(bundle_swift.join("FilmGrain.mlmodelc/model.mil").is_file());
    let log_after_swift = fs::read_to_string(&log_file).unwrap();
    let lines_after_swift: Vec<&str> = log_after_swift.lines().collect();
    assert_eq!(
        lines_after_swift.len(),
        3,
        "Swift miss must invoke compile + generate: {lines_after_swift:?}"
    );
    assert!(lines_after_swift[1].starts_with("compile "));
    assert!(
        lines_after_swift[2].starts_with("generate ")
            && lines_after_swift[2].contains("--language Swift"),
        "expected Swift generate invocation, got: {}",
        lines_after_swift[2]
    );

    // 4. Automatic on the same Swift target shares the Swift CAS entry (0 extra invocations).
    target
        .build_settings
        .insert("COREML_CODEGEN_LANGUAGE".into(), "Automatic".into());
    let (gen_auto, compiled_auto) =
        compile_coreml_models_to_cas(&target, &repo, "17.0", &ctx).unwrap();
    assert_eq!(compiled_auto.as_deref(), Some(compiled_swift_dir.as_path()));
    assert_eq!(gen_auto.swift_files.len(), 1);
    assert_eq!(fs::read_to_string(&log_file).unwrap().lines().count(), 3);

    // 5. Switching back to None hits the None CAS entry and never leaks Swift wrappers.
    target
        .build_settings
        .insert("COREML_CODEGEN_LANGUAGE".into(), "None".into());
    let (gen_none_again, compiled_none_again) =
        compile_coreml_models_to_cas(&target, &repo, "17.0", &ctx).unwrap();
    assert_eq!(
        compiled_none_again.as_deref(),
        Some(compiled_none_dir.as_path())
    );
    assert!(gen_none_again.swift_files.is_empty());
    assert_eq!(fs::read_to_string(&log_file).unwrap().lines().count(), 3);

    // 6. Exactly 2 committed CAS entries exist under `<cache>/coremlc/`.
    let cas_entries: Vec<PathBuf> = fs::read_dir(cache.join("coremlc"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.join(".done").is_file())
        .collect();
    assert_eq!(
        cas_entries.len(),
        2,
        "expected 2 coremlc CAS entries: {cas_entries:?}"
    );
}

#[cfg(unix)]
#[test]
fn intentbuilderc_compile_passes_existing_output_directory_and_materializes_compiled_def() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let cache = td.path().join("cache");
    let bundle = td.path().join("bundle");
    let def_path = repo.join("Intents/Intents.intentdefinition");
    fs::create_dir_all(def_path.parent().unwrap()).unwrap();
    fs::create_dir_all(&cache).unwrap();
    fs::write(&def_path, b"<plist/>").unwrap();

    let args = build_intentbuilderc_compile_args(&def_path, &cache, Some("AM"));
    assert_eq!(
        args,
        vec![
            "compile",
            "-input",
            &def_path.display().to_string(),
            "-output",
            &cache.display().to_string(),
            "-classPrefix",
            "AM",
        ]
    );

    // Stub mirrors real Xcode 27.2 (27B52) `xcrun intentbuilderc`: `-output` MUST already
    // exist as a directory and `compile` writes `<output>/<basename>.intentdefinition` inside
    // it (failing with `The file “<name>” doesn’t exist.` when given a nonexistent file path).
    let stub = td.path().join("fake-intentbuilderc.sh");
    let log = td.path().join("intentbuilderc.log");
    xcloom_test_support::write_cached_stub_script(
        &stub,
        &format!(
            r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
cmd="$1"; shift
in_path=""
out_dir=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -input) in_path="$2"; shift 2 ;;
    -output) out_dir="$2"; shift 2 ;;
    *) shift ;;
  esac
done
if [ ! -d "$out_dir" ]; then
  printf 'The file \342\200\234%s\342\200\235 doesn\342\200\231t exist.\n' "$(basename "$out_dir")" >&2
  exit 1
fi
if [ "$cmd" = "compile" ]; then
  cp "$in_path" "$out_dir/$(basename "$in_path")"
elif [ "$cmd" = "generate" ]; then
  printf 'import Intents\n' > "$out_dir/PlayIntent.swift"
fi
"#,
            log = log.display()
        ),
    );

    let mut tc = super::super::tests::synthetic_test_toolchain(td.path(), None);
    tc.intentbuilderc_bin = Some(stub);
    let stat_cache = StatHashCache::in_memory();
    let hdr_cache = std::sync::Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cache,
        global_cache_dir: None,
        shared_module_cache: td.path(),
        session_file: None,
        sandbox: None,
        flag_policy: None,
        stat_cache: &stat_cache,
        hdr_dir_cache: &hdr_cache,
        budget: None,
        pcm_gate: None,
        counters: &counters,
        cocoapods_state_digest: None,
        source_packages_dirs: &[],
        index_store_path: None,
        mat_dir: None,
    };
    let mut target = stub_coreml_target(PathBuf::new(), Vec::new(), None);
    target.id = "T_INTENTS".into();
    target.name = "Amperfy".into();
    target.product_name = "Amperfy".into();
    target.module_name = "Amperfy".into();
    target.bundle_id = "com.example.amperfy".into();
    target.deployment_target = "16.0".into();
    target.ml_models.clear();
    target.intent_definitions.push(def_path.clone());
    target
        .build_settings
        .insert("INTENTS_CODEGEN_LANGUAGE".into(), "Swift".into());

    let generated =
        compile_intentdefinitions_cached(&target, &repo, "16.0", Some(&bundle), &ctx).unwrap();
    assert_eq!(generated.swift_files.len(), 1);
    assert!(bundle.join("Intents.intentdefinition").is_file());
    let logged = fs::read_to_string(&log).unwrap();
    let first_line = logged.lines().next().unwrap_or("");
    assert!(
        first_line.starts_with("compile ") && !first_line.ends_with("Intents.intentdefinition"),
        "compile -output must be the stage directory, not a file path: {first_line}"
    );
}
