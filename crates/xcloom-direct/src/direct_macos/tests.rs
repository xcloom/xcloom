use super::action_plan::lower_swiftc_args_to_frontend_args;
use super::appintents::{
    format_strip_tag, resolve_strip_style, should_strip_installed_product,
    should_strip_swift_symbols, swift_source_uses_appintents, StripStyle,
};
use super::bundle::{
    appex_embed_subdir, appex_embed_subdir_for_platform, bundle_resource_outputs_present,
    compute_bundle_resources_digest, replay_script_memo_root_delta,
    run_trusted_shell_script_phases, target_asset_catalogs, BundleIncrementalState,
    ScriptMemoRootDelta, ScriptPhaseEnv,
};
use super::clang_compile::{
    clang_group_batch_threshold, compile_c_file_cached_direct_for_target, compute_c_file_cache_key,
    compute_c_file_cache_key_with_cas_roots_and_pods, compute_c_file_cache_key_with_pods,
    CCompileSpec,
};
use super::cocoapods::is_direct_macos_supported_dep_product_type;
use super::core_budget::pack_lpt_swift_batches;
use super::extra_compilers::{build_legacy_target_direct, run_custom_pbx_build_rules_cached};
use super::hot::{persist_app_hot_index, PersistAppHotIndexSpec};
use super::keys::resolve_global_direct_cas_dir_from_env;
use super::keys::{
    atomic_commit_dir_to_cas, atomic_commit_dir_to_cas_excluding, atomic_commit_file_to_cas,
    compute_actool_cache_key_with_backend_and_stat_cache, compute_actool_cache_key_with_symbols,
    compute_link_cache_key_with_precomputed, compute_swift_target_cache_key_fast,
    fingerprint_xcframework_slice, hash_bytes_hex, hash_file_len_prefixed, LinkKeyInput,
    LinkKeyInputs, SwiftKeyInputs,
};
use super::link::BuiltDirectTarget;
use super::non_app::{
    build_aggregate_target_direct, dir_tree_stat_signature_excluding, TargetCompileInputs,
};
use super::objc_fw::{
    build_c_source_compile_args, compute_c_target_hdr_fingerprints, stage_framework_export,
    stage_framework_underlying, CSourceCompileArgsSpec, CTargetHeaderFingerprints,
};
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
use super::pcm_seed::resolve_build_module_cache_dir;
use super::perfile_cas::{
    compute_c_perfile_base_key, mark_perfile_swift_env_seen, perfile_swift_env_seen,
    record_swift_fastpath_artifact, DepPathNormalizer, SwiftPerFileEnv, SwiftPerFileMemo,
};
use super::preflight::{filter_direct_plan_unsupported_inputs, load_or_parse_xcodeproj_cached};
use super::resources::{
    compile_mapc_cached, compile_xcstrings_to_cas_entry, compute_xcstrings_symbols_cache_key,
    generate_xcstrings_swift_symbols_cached, resolve_asset_catalog_optimization,
    resolve_target_app_icon_name, target_generates_string_catalog_symbols, target_xcstrings_files,
};
use super::signing::{
    collect_candidate_profiles, filter_entitlements_for_platform,
    resolve_bundle_entitlements_for_platform, resolve_simulator_embedded_entitlements,
    select_simulator_keychain_team_from_report,
};
use super::spm_build::{
    fingerprint_header_dirs_memoized, spm_artifact_from_dir, BuiltDirectSpmTarget,
    CachedSpmTargetMeta, CompiledSpmGraphOut, SpmArtifactExtras, SpmInterfaceInfo,
};
use super::spm_target::{
    build_spm_c_source_compile_args, compute_spm_target_cache_key, write_swift_rsp_file,
    SpmTargetKeyInputs,
};
use super::swift_compile::{
    compile_swift_target_direct, finalize_2pass_local_env_hex, local_obj_stamp_matches,
    swift_state_covers_request, sync_shadow_file_clone_if_changed, sync_shadow_file_if_changed,
    unit_test_key_tag, LocalObjStamp, SwiftIncState, SwiftTargetCompileSpec,
};
use super::toolchain::{
    append_dedup_plugin_args, apply_extra_build_settings_to_targets, cached_diag_sidecar_path,
    diagnostic_matches_source_rel, parse_direct_compiler_warnings, read_cached_sidecar_diagnostics,
    resolve_clang_opt_flag, resolve_effective_link_lto_mode, resolve_linker_opt_flag,
    resolve_llvm_lto_mode, resolve_local_index_store_path, resolve_swift_lto_mode,
    resolve_swift_opt_flag, set_path_mtime, target_application_extension_api_only,
    target_supports_platform, validate_direct_flags_with_policy, write_cached_sidecar_diagnostics,
    LlvmLtoMode, SpmBuildTuning,
};
use super::*;
use crate::pbxproj_build::{
    build_resolved_appex_info_plist_with_manifest, compute_object_cache_toolchain_digest,
    LinuxProjectKind, PbxProject, ResolvedPbxTarget,
};
use crate::xcodegen::parse_xcodegen_file;
use plist::{Dictionary, Value as PlistValue};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(feature = "oracle-tests")]
use std::process::Command;
use std::time::{Duration, UNIX_EPOCH};
use xcloom_core::cas_entry::PublishMeta;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_core::toolchain::SdkManifest;
use xcloom_sign::SigningMaterial;

#[test]
fn target_triple_covers_simulator_device_and_macos() {
    assert_eq!(
        macos_direct_target_triple(ApplePlatform::IosSimulator, "16.4"),
        "arm64-apple-ios16.4-simulator"
    );
    assert_eq!(
        macos_direct_target_triple(ApplePlatform::Ios, "16.4"),
        "arm64-apple-ios16.4"
    );
    assert_eq!(
        macos_direct_target_triple(ApplePlatform::MacOs, "14.0"),
        "arm64-apple-macos14.0"
    );
}

#[test]
fn xcode_swift6_approachable_concurrency_and_upcoming_feature_flags_expand() {
    let mut settings = BTreeMap::new();
    settings.insert("SWIFT_APPROACHABLE_CONCURRENCY".into(), "YES".into());
    settings.insert(
        "SWIFT_UPCOMING_FEATURE_INTERNAL_IMPORTS_BY_DEFAULT".into(),
        "YES".into(),
    );
    settings.insert("SWIFT_DEFAULT_ACTOR_ISOLATION".into(), "MainActor".into());
    let mut flags = Vec::new();
    append_xcode_swift_concurrency_flags(&settings, &mut flags);
    let joined = flags.join(" ");
    assert!(joined.contains("-enable-upcoming-feature InferIsolatedConformances"));
    assert!(joined.contains("-enable-upcoming-feature NonisolatedNonsendingByDefault"));
    assert!(joined.contains("-enable-upcoming-feature InternalImportsByDefault"));
    assert!(joined.contains("-default-isolation MainActor"));
}

#[test]
fn cross_worktree_swift_and_actool_and_link_cache_keys_are_identical() {
    let td = tempfile::tempdir().unwrap();
    let wt1 = td.path().join("wt_alpha");
    let wt2 = td.path().join("wt_beta");
    for wt in [&wt1, &wt2] {
        fs::create_dir_all(wt.join("App/Assets.xcassets/AccentColor.colorset")).unwrap();
        fs::create_dir_all(wt.join("Include")).unwrap();
        fs::write(wt.join("App/Main.swift"), "public let x = 1\n").unwrap();
        fs::write(wt.join("App/Helper.swift"), "public let y = 2\n").unwrap();
        fs::write(wt.join("Include/hdr.h"), "#define H 1\n").unwrap();
        fs::write(
            wt.join("App/Assets.xcassets/Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        fs::write(
            wt.join("App/Assets.xcassets/AccentColor.colorset/Contents.json"),
            r#"{"colors":[{"idiom":"universal"}],"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
    }
    let tc_domain = compute_object_cache_toolchain_digest(
        "Swift 6.4",
        "clang 21.0",
        "27.1",
        "27A9275",
        "arm64-apple-ios16.4-simulator",
    );

    let k1 = compute_swift_target_cache_key(
        b"xcloom-direct-swift-inc-v2\0",
        &tc_domain,
        &wt1,
        &[
            format!("-I{}", wt1.join("Include").display()),
            "-Onone".into(),
        ],
        None,
        &[],
        None,
        &[],
        &[],
        &[wt1.join("Include")],
        &[wt1.join("App/Main.swift"), wt1.join("App/Helper.swift")],
    )
    .unwrap();
    let k2 = compute_swift_target_cache_key(
        b"xcloom-direct-swift-inc-v2\0",
        &tc_domain,
        &wt2,
        &[
            format!("-I{}", wt2.join("Include").display()),
            "-Onone".into(),
        ],
        None,
        &[],
        None,
        &[],
        &[],
        &[wt2.join("Include")],
        &[wt2.join("App/Main.swift"), wt2.join("App/Helper.swift")],
    )
    .unwrap();
    assert_eq!(k1, k2, "Swift cache key must be worktree-path-independent");

    fs::write(wt2.join("App/Helper.swift"), "public let y = 3\n").unwrap();
    let k2_edited = compute_swift_target_cache_key(
        b"xcloom-direct-swift-inc-v2\0",
        &tc_domain,
        &wt2,
        &[
            format!("-I{}", wt2.join("Include").display()),
            "-Onone".into(),
        ],
        None,
        &[],
        None,
        &[],
        &[],
        &[wt2.join("Include")],
        &[wt2.join("App/Main.swift"), wt2.join("App/Helper.swift")],
    )
    .unwrap();
    assert_ne!(
        k1, k2_edited,
        "1-byte source edit must change Swift cache key"
    );

    let ak1 = compute_actool_cache_key(
        &[wt1.join("App/Assets.xcassets")],
        &wt1,
        Some("AppIcon"),
        Some("AccentColor"),
        None,
        ApplePlatform::IosSimulator,
        "16.4",
        "27A9275",
        &["iphone".into(), "ipad".into()],
        "en",
    )
    .unwrap();
    let ak2 = compute_actool_cache_key(
        &[wt2.join("App/Assets.xcassets")],
        &wt2,
        Some("AppIcon"),
        Some("AccentColor"),
        None,
        ApplePlatform::IosSimulator,
        "16.4",
        "27A9275",
        &["iphone".into(), "ipad".into()],
        "en",
    )
    .unwrap();
    assert_eq!(
        ak1, ak2,
        "actool cache key must be worktree-path-independent"
    );

    let obj1 = td.path().join("a1.o");
    let obj2 = td.path().join("a2.o");
    fs::write(&obj1, b"MACHO_OBJ_BYTES").unwrap();
    fs::write(&obj2, b"MACHO_OBJ_BYTES").unwrap();
    let lk1 = compute_link_cache_key(
        &tc_domain,
        "arm64-apple-ios16.4-simulator",
        false,
        false,
        true,
        None,
        &wt1,
        &[format!("-L{}", wt1.display()), "-ObjC".into()],
        &[obj1],
    )
    .unwrap();
    let lk2 = compute_link_cache_key(
        &tc_domain,
        "arm64-apple-ios16.4-simulator",
        false,
        false,
        true,
        None,
        &wt2,
        &[format!("-L{}", wt2.display()), "-ObjC".into()],
        std::slice::from_ref(&obj2),
    )
    .unwrap();
    assert_eq!(lk1, lk2, "link cache key must be worktree-path-independent");

    fs::write(&obj2, b"MACHO_OBJ_BYTES_MODIFIED").unwrap();
    let lk2_mod = compute_link_cache_key(
        &tc_domain,
        "arm64-apple-ios16.4-simulator",
        false,
        false,
        true,
        None,
        &wt2,
        &[format!("-L{}", wt2.display()), "-ObjC".into()],
        &[obj2],
    )
    .unwrap();
    assert_ne!(
        lk1, lk2_mod,
        "modified object bytes must change link cache key"
    );
}

#[test]
fn direct_engine_fails_closed_on_unsupported_run_script_phase() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("UnsupportedRepo");
    let xcodeproj = repo.join("Demo.xcodeproj");
    fs::create_dir_all(&xcodeproj).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(
        repo.join("Sources/App.swift"),
        "@main struct Demo { static func main() {} }\n",
    )
    .unwrap();
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		0001 = { isa = PBXBuildFile; fileRef = 0002; };
		0002 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/App.swift; sourceTree = "<group>"; };
		0003 = { isa = PBXGroup; children = ( 0002, ); sourceTree = "<group>"; };
		0004 = { isa = PBXSourcesBuildPhase; files = ( 0001, ); };
		0005 = { isa = PBXShellScriptBuildPhase; name = "Custom Gen"; shellScript = "echo hi"; };
		0006 = { isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = Demo; PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.demo"; IPHONEOS_DEPLOYMENT_TARGET = 16.4; }; };
		0007 = { isa = XCConfigurationList; buildConfigurations = ( 0006, ); defaultConfigurationName = Debug; };
		0008 = { isa = PBXNativeTarget; buildConfigurationList = 0007; buildPhases = ( 0004, 0005, ); name = Demo; productName = Demo; productType = "com.apple.product-type.application"; };
		0009 = { isa = PBXProject; buildConfigurationList = 0007; mainGroup = 0003; targets = ( 0008, ); };
	};
	rootObject = 0009;
}
"#;
    fs::write(xcodeproj.join("project.pbxproj"), pbx).unwrap();

    let opts = MacosDirectBuildOptions::new(&repo, td.path().join("work"), td.path().join("cache"));
    let err = build_macos_direct(&opts).unwrap_err().to_string();
    assert!(
        err.contains("run-script") || err.contains("DEVELOPER_DIR"),
        "expected explicit unsupported or toolchain error, got: {err}"
    );
}

#[test]
fn shadow_src_sync_preserves_unchanged_mtimes_and_bumps_edited_file_mtime() {
    let td = tempfile::tempdir().unwrap();
    let src_a = td.path().join("A.swift");
    let src_b = td.path().join("B.swift");
    let sh_a = td.path().join("shadow/A.swift");
    let sh_b = td.path().join("shadow/B.swift");

    let a_v1 = b"public let a = 1\n";
    let b_v1 = b"public let b = 2\n";
    fs::write(&src_a, a_v1).unwrap();
    fs::write(&src_b, b_v1).unwrap();
    let ha1 = hash_bytes_hex(a_v1);
    let hb1 = hash_bytes_hex(b_v1);

    assert!(sync_shadow_file_if_changed(&src_a, &sh_a, a_v1, &ha1, None, None).unwrap());
    assert!(sync_shadow_file_if_changed(&src_b, &sh_b, b_v1, &hb1, None, None).unwrap());
    let mtime_a_1 = fs::metadata(&sh_a).unwrap().modified().unwrap();
    let mtime_b_1 = fs::metadata(&sh_b).unwrap().modified().unwrap();

    assert!(
        !sync_shadow_file_if_changed(&src_b, &sh_b, b_v1, &hb1, Some(&hb1), Some(mtime_b_1))
            .unwrap()
    );
    assert_eq!(fs::metadata(&sh_b).unwrap().modified().unwrap(), mtime_b_1);

    let a_v2 = b"public let a = 2\n";
    let ha2 = hash_bytes_hex(a_v2);
    let future_priors = mtime_a_1 + Duration::from_secs(10);
    assert!(sync_shadow_file_if_changed(
        &src_a,
        &sh_a,
        a_v2,
        &ha2,
        Some(&ha1),
        Some(future_priors)
    )
    .unwrap());
    let mtime_a_2 = fs::metadata(&sh_a).unwrap().modified().unwrap();
    assert!(
        mtime_a_2 > future_priors,
        "edited shadow file mtime must strictly exceed priors mtime"
    );
    assert_eq!(fs::read(&sh_a).unwrap(), a_v2);
}

#[test]
fn actool_and_link_cas_roundtrip_via_clonefile() {
    let td = tempfile::tempdir().unwrap();
    let cache = td.path().join("cas");
    let work_a = td.path().join("work_a");
    let work_b = td.path().join("work_b");
    fs::create_dir_all(&work_a).unwrap();
    fs::create_dir_all(&work_b).unwrap();

    let src_dir = td.path().join("stage_actool");
    fs::create_dir_all(src_dir.join("outputs")).unwrap();
    fs::write(src_dir.join("outputs/Assets.car"), b"BOMStore-mock").unwrap();
    fs::write(src_dir.join("partial-info.plist"), b"<plist/>").unwrap();

    let cas_dir = cache.join("actool/deadbeef");
    atomic_commit_dir_to_cas(&src_dir, &cas_dir, PublishMeta::default()).unwrap();
    atomic_commit_dir_to_cas(&src_dir, &cas_dir, PublishMeta::default()).unwrap();
    clone_or_copy_entry(
        &cas_dir.join("outputs/Assets.car"),
        &work_a.join("Assets.car"),
    )
    .unwrap();
    clone_or_copy_entry(
        &cas_dir.join("outputs/Assets.car"),
        &work_b.join("Assets.car"),
    )
    .unwrap();
    assert_eq!(
        fs::read(work_a.join("Assets.car")).unwrap(),
        b"BOMStore-mock"
    );
    assert_eq!(
        fs::read(work_b.join("Assets.car")).unwrap(),
        b"BOMStore-mock"
    );

    let bin_src = td.path().join("linked.bin");
    fs::write(&bin_src, b"\xcf\xfa\xed\xfe").unwrap();
    let cas_bin = cache.join("link/cafebabe/bin");
    atomic_commit_file_to_cas(&bin_src, &cas_bin, PublishMeta::default()).unwrap();
    atomic_commit_file_to_cas(&bin_src, &cas_bin, PublishMeta::default()).unwrap();
    assert_eq!(fs::read(&cas_bin).unwrap(), b"\xcf\xfa\xed\xfe");
}

#[test]
fn appex_embed_subdir_routes_extensionkit_to_extensions_and_classic_to_plugins() {
    assert_eq!(
        appex_embed_subdir("com.apple.product-type.extensionkit-extension"),
        "Extensions"
    );
    assert_eq!(
        appex_embed_subdir("com.apple.product-type.app-extension"),
        "PlugIns"
    );
    assert_eq!(
        appex_embed_subdir("com.apple.product-type.watchkit2-extension"),
        "PlugIns"
    );
}

#[test]
fn filter_entitlements_strips_restricted_keys_on_ios_simulator_and_keeps_on_device() {
    let mut ent = Dictionary::new();
    ent.insert(
        "aps-environment".into(),
        PlistValue::String("development".into()),
    );
    ent.insert(
        "com.apple.developer.applesignin".into(),
        PlistValue::Array(vec![PlistValue::String("Default".into())]),
    );
    ent.insert(
        "com.apple.security.application-groups".into(),
        PlistValue::Array(vec![PlistValue::String("group.io.xcloom.demo".into())]),
    );

    let sim_ent = filter_entitlements_for_platform(Some(ent.clone()), ApplePlatform::IosSimulator)
        .expect("simulator ad-hoc signing emits explicit empty dict for DER entitlement slot");
    assert!(
        sim_ent.is_empty(),
        "simulator ad-hoc LC_CODE_SIGNATURE must strip all device-restricted entitlements, got: {sim_ent:?}"
    );
    let device_ent = filter_entitlements_for_platform(Some(ent), ApplePlatform::Ios).unwrap();
    assert!(device_ent.contains_key("aps-environment"));
    assert!(device_ent.contains_key("com.apple.developer.applesignin"));
    assert!(device_ent.contains_key("com.apple.security.application-groups"));
}

#[test]
fn simulator_embedded_entitlements_expands_cloudkit_xml_and_der_without_touching_lc_code_signature()
{
    let td = tempfile::tempdir().unwrap();
    let ent_path = td.path().join("Sample.entitlements");
    fs::write(
        &ent_path,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>com.apple.developer.icloud-container-identifiers</key>
	<array>
		<string>iCloud.$(PRODUCT_BUNDLE_IDENTIFIER)</string>
	</array>
	<key>com.apple.developer.icloud-services</key>
	<array>
		<string>CloudKit</string>
	</array>
</dict>
</plist>"#,
    )
    .unwrap();

    let mut build_settings = BTreeMap::new();
    build_settings.insert("DEVELOPMENT_TEAM".into(), "TEAM012345".into());
    build_settings.insert("PRODUCT_BUNDLE_IDENTIFIER".into(), "app.sample.ios".into());
    let target = ResolvedPbxTarget {
        id: "T_SAMPLE".into(),
        name: "Sample".into(),
        module_name: "Sample".into(),
        product_name: "Sample".into(),
        product_type: "com.apple.product-type.application".into(),
        bundle_id: "app.sample.ios".into(),
        marketing_version: "1.0.0".into(),
        current_project_version: "1".into(),
        deployment_target: "18.0".into(),
        explicit_deployment_target: None,
        infoplist_file: None,
        info_plist_properties: Dictionary::new(),
        generate_infoplist: true,
        code_sign_entitlements: Some(ent_path),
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
    };

    // Device platform uses LC_CODE_SIGNATURE instead of simulator __TEXT,__entitlements sections.
    assert!(resolve_simulator_embedded_entitlements(
        &target,
        "",
        "app.sample.ios",
        ApplePlatform::Ios
    )
    .unwrap()
    .is_none());

    let sim_ent = resolve_simulator_embedded_entitlements(
        &target,
        "",
        "app.sample.ios",
        ApplePlatform::IosSimulator,
    )
    .unwrap()
    .expect("simulator target with CODE_SIGN_ENTITLEMENTS must produce embedded XML + DER");

    let parsed: plist::Dictionary = plist::from_bytes(&sim_ent.xml_bytes).unwrap();
    assert_eq!(
        parsed
            .get("application-identifier")
            .and_then(|v| v.as_string()),
        Some("TEAM012345.app.sample.ios")
    );
    assert_eq!(
        parsed
            .get("com.apple.developer.icloud-container-identifiers")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.as_string()),
        Some("iCloud.app.sample.ios")
    );
    assert_eq!(
        parsed
            .get("com.apple.developer.icloud-services")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.as_string()),
        Some("CloudKit")
    );
    assert_eq!(
        sim_ent.der_bytes,
        xcloom_sign::der_cms::encode_entitlements_der(&parsed)
    );
    // Matches Apple CoreEntitlements DER tag 0x70 + version 1 + context [16] 0xb0.
    assert_eq!(sim_ent.der_bytes[0], 0x70);

    // Simulator target without CODE_SIGN_ENTITLEMENTS still emits minimal application-identifier;
    // $(CFBundleIdentifier) expands, and macOS-only com.apple.security.* sandbox keys are stripped
    // while com.apple.security.application-groups is preserved.
    let ent_mp = td.path().join("Multi.entitlements");
    fs::write(
        &ent_mp,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>com.apple.developer.ubiquity-kvstore-identifier</key><string>$(TeamIdentifierPrefix)$(CFBundleIdentifier)</string>
  <key>com.apple.security.app-sandbox</key><true/>
  <key>com.apple.security.files.user-selected.read-only</key><true/>
  <key>com.apple.security.network.client</key><true/>
  <key>com.apple.security.application-groups</key><array><string>group.$(CFBundleIdentifier)</string></array>
</dict></plist>"#,
    )
    .unwrap();
    let mut mp_target = target.clone();
    mp_target.code_sign_entitlements = Some(ent_mp.clone());
    mp_target.build_settings.insert(
        "CODE_SIGN_ENTITLEMENTS".into(),
        ent_mp.display().to_string(),
    );
    let mp_ent = resolve_simulator_embedded_entitlements(
        &mp_target,
        "TEAM012345",
        "app.sample.ios",
        ApplePlatform::IosSimulator,
    )
    .unwrap()
    .expect("multiplatform simulator target must produce embedded entitlements");
    let mp_parsed: plist::Dictionary = plist::from_bytes(&mp_ent.xml_bytes).unwrap();
    assert_eq!(
        mp_parsed
            .get("com.apple.developer.ubiquity-kvstore-identifier")
            .and_then(|v| v.as_string()),
        Some("TEAM012345.app.sample.ios")
    );
    assert!(!mp_parsed.contains_key("com.apple.security.app-sandbox"));
    assert!(!mp_parsed.contains_key("com.apple.security.files.user-selected.read-only"));
    assert!(!mp_parsed.contains_key("com.apple.security.network.client"));
    assert_eq!(
        mp_parsed
            .get("com.apple.security.application-groups")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.as_string()),
        Some("group.app.sample.ios")
    );

    let mut no_ent_target = target.clone();
    no_ent_target.code_sign_entitlements = None;
    no_ent_target
        .build_settings
        .remove("CODE_SIGN_ENTITLEMENTS");
    let min_ent = resolve_simulator_embedded_entitlements(
        &no_ent_target,
        "TEAM012345",
        "app.sample.watch",
        ApplePlatform::IosSimulator,
    )
    .unwrap()
    .expect("simulator executable without CODE_SIGN_ENTITLEMENTS must emit application-identifier");
    let min_parsed: plist::Dictionary = plist::from_bytes(&min_ent.xml_bytes).unwrap();
    assert_eq!(
        min_parsed
            .get("application-identifier")
            .and_then(|v| v.as_string()),
        Some("TEAM012345.app.sample.watch")
    );
}

#[test]
fn target_supports_platform_filters_watchos_on_ios_simulator() {
    let mut watch_settings = BTreeMap::new();
    watch_settings.insert("SDKROOT".to_string(), "watchos".to_string());
    watch_settings.insert(
        "SUPPORTED_PLATFORMS".to_string(),
        "watchos watchsimulator".to_string(),
    );
    let watch_target = ResolvedPbxTarget {
        id: "T1".into(),
        name: "CompanionWatch".into(),
        module_name: "CompanionWatch".into(),
        product_name: "CompanionWatch".into(),
        product_type: "com.apple.product-type.application".into(),
        bundle_id: "io.xcloom.demo.watch".into(),
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        deployment_target: "10.0".into(),
        explicit_deployment_target: None,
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
        build_settings: watch_settings,
        settings_diagnostics: Vec::new(),
    };
    assert!(!target_supports_platform(
        &watch_target,
        ApplePlatform::IosSimulator
    ));
    assert!(!target_supports_platform(&watch_target, ApplePlatform::Ios));

    let mut ios_target = watch_target.clone();
    ios_target
        .build_settings
        .insert("SDKROOT".into(), "iphoneos".into());
    ios_target.build_settings.insert(
        "SUPPORTED_PLATFORMS".into(),
        "iphoneos iphonesimulator".into(),
    );
    assert!(target_supports_platform(
        &ios_target,
        ApplePlatform::IosSimulator
    ));
    assert!(!target_supports_platform(&ios_target, ApplePlatform::MacOs));
}

#[test]
fn precomputed_link_cache_key_matches_full_file_hash_byte_for_byte() {
    let td = tempfile::tempdir().unwrap();
    let a1 = td.path().join("libAlpha.a");
    let a2 = td.path().join("libBeta.a");
    let obj = td.path().join("Main.o");
    fs::write(&a1, b"!<arch>\nalpha-payload-1234").unwrap();
    fs::write(&a2, b"!<arch>\nbeta-payload-5678").unwrap();
    fs::write(&obj, b"\xcf\xfa\xed\xfe-object").unwrap();

    let tc_domain = [0x42u8; 32];
    let flags = vec!["-framework".to_string(), "UIKit".to_string()];
    let full = compute_link_cache_key(
        &tc_domain,
        "arm64-apple-ios26.0-simulator",
        false,
        false,
        true,
        None,
        td.path(),
        &flags,
        &[obj.clone(), a1.clone(), a2.clone()],
    )
    .unwrap();
    let d1 = hash_file_len_prefixed(&a1).unwrap();
    let d2 = hash_file_len_prefixed(&a2).unwrap();
    let precomp = compute_link_cache_key_with_precomputed(&LinkKeyInputs {
        tc_domain: &tc_domain,
        triple: "arm64-apple-ios26.0-simulator",
        is_dylib: false,
        is_appex: false,
        is_debug: true,
        install_name: None,
        source_root: td.path(),
        normalized_link_flags: &flags,
        ordered_inputs: &[
            LinkKeyInput::File(obj),
            LinkKeyInput::Precomputed(d1),
            LinkKeyInput::Precomputed(d2),
        ],
        cocoapods_state_digest: None,
    })
    .unwrap();
    assert_eq!(full, precomp);
}

#[test]
fn core_budget_enforces_slot_limits_and_releases_on_drop() {
    let budget = CoreBudget::new(4);
    let p1 = budget.acquire_high(1);
    assert_eq!(p1.slots, 1);
    let p2 = budget.acquire_low_up_to(1, 8);
    assert_eq!(p2.slots, 3);
    drop(p1);
    let p3 = budget.acquire_low_up_to(1, 4);
    assert_eq!(p3.slots, 1);
    drop(p2);
    drop(p3);
    let p4 = budget.acquire_low_up_to(1, 4);
    assert_eq!(p4.slots, 4);
    drop(p4);

    // E-core bonus slots allow C tasks to run concurrently even when all P-core slots are busy
    let hybrid = CoreBudget::new_with_e_bonus(2, 2);
    let s1 = hybrid.acquire_high(2);
    let c1 = hybrid.acquire_c_slot();
    let c2 = hybrid.acquire_c_slot();
    assert!(c1.from_e_bonus && c2.from_e_bonus);
    drop(s1);
    drop(c1);
    drop(c2);
}

#[test]
fn global_direct_cas_dir_gating_never_touches_home_in_tests_and_respects_env() {
    assert!(
        default_global_direct_cas_dir().is_none(),
        "default_global_direct_cas_dir must always return None under #[cfg(test)]"
    );
    assert_eq!(
        resolve_global_direct_cas_dir_from_env(
            Some("1"),
            Some("/tmp/gcas"),
            Some(Path::new("/home/u/.cache/xcloom"))
        ),
        None
    );
    assert_eq!(
        resolve_global_direct_cas_dir_from_env(
            Some("true"),
            None,
            Some(Path::new("/home/u/.cache/xcloom"))
        ),
        None
    );
    assert_eq!(
        resolve_global_direct_cas_dir_from_env(
            None,
            Some("/tmp/custom-gcas"),
            Some(Path::new("/home/u/.cache/xcloom"))
        ),
        Some(PathBuf::from("/tmp/custom-gcas"))
    );
    assert_eq!(
        resolve_global_direct_cas_dir_from_env(
            None,
            None,
            Some(Path::new("/tmp/fake-home/.cache/xcloom"))
        ),
        Some(PathBuf::from(
            "/tmp/fake-home/.cache/xcloom/global-direct-cas"
        ))
    );
}

#[test]
fn set_path_mtime_clamps_directory_and_file_timestamps() {
    let td = tempfile::tempdir().unwrap();
    let deps_dir = td.path().join("swift-deps");
    fs::create_dir_all(&deps_dir).unwrap();
    let mod_file = deps_dir.join("Foo.swiftmodule");
    fs::write(&mod_file, b"swiftmodule-bytes").unwrap();

    let target_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    set_path_mtime(&mod_file, target_time, true);
    set_path_mtime(&deps_dir, target_time, true);

    let dir_secs = fs::metadata(&deps_dir)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let file_secs = fs::metadata(&mod_file)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(dir_secs, 1_700_000_000);
    assert_eq!(file_secs, 1_700_000_000);
}

#[test]
fn swiftc_args_to_frontend_args_unwraps_xfrontend_and_drops_driver_flags() {
    let input: Vec<String> = [
        "-target",
        "arm64-apple-ios18.0-simulator",
        "-whole-module-optimization",
        "-Xfrontend",
        "-enable-experimental-feature",
        "-Xfrontend",
        "StrictConcurrency",
        "-j",
        "16",
        "-enable-batch-mode",
        "-DDEBUG",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let got = lower_swiftc_args_to_frontend_args(&input);
    assert_eq!(
        got,
        vec![
            "-target",
            "arm64-apple-ios18.0-simulator",
            "-enable-experimental-feature",
            "StrictConcurrency",
            "-DDEBUG",
        ]
    );
}

#[test]
fn direct_hot_dylib_fails_closed_when_hot_index_missing() {
    let td = tempfile::tempdir().unwrap();
    let f = td.path().join("Demo.swift");
    fs::write(&f, "public let x = 1\n").unwrap();
    let err = build_direct_hot_dylib(&DirectHotPatchOptions {
        run: Default::default(),
        work_dir: td.path().join("work"),
        file_path: f,
        scheme_or_target: None,
        platform: None,
        out_dylib: None,
        developer_dir: None,
        team_id: String::new(),
        signing_material: SigningMaterial::AdHoc,
    })
    .unwrap_err()
    .to_string();
    assert!(err.contains("hot index not found"));
}

#[test]
fn pack_lpt_swift_batches_isolates_large_files_and_caps_batch_bytes() {
    let mut sizes: Vec<(usize, u64)> = Vec::new();
    // 5 very large SwiftUI files (>= 20 KiB)
    for i in 0..5 {
        sizes.push((i, 50_000 + (i as u64) * 10_000));
    }
    // 35 medium/small files
    for i in 5..40 {
        sizes.push((i, if i < 15 { 18_000 } else { 4_000 }));
    }
    let batches = pack_lpt_swift_batches(&sizes);
    // Medium modules (40 files) pack into bounded balanced LPT byte-bins (<= 10 processes) with
    // the heaviest outlier files placed in the earliest, lightest bins.
    assert!(
        batches.len() <= 10,
        "expected <= 10 balanced batches for 40 files, got {}",
        batches.len()
    );
    assert_eq!(batches[0][0], 4);
    assert!(batches.iter().any(|b| b[0] == 3));
    // Every index 0..40 appears exactly once
    let mut seen: Vec<usize> = batches.iter().flatten().copied().collect();
    seen.sort();
    assert_eq!(seen, (0..40).collect::<Vec<_>>());
}

#[test]
fn pack_lpt_swift_batches_balances_large_monolithic_targets_into_bounded_waves() {
    let mut sizes: Vec<(usize, u64)> = Vec::new();
    for i in 0..600 {
        sizes.push((
            i,
            if i < 6 {
                60_000
            } else {
                4_000 + ((i % 7) as u64) * 1_500
            },
        ));
    }
    let batches = pack_lpt_swift_batches(&sizes);
    // Large monolithic modules (>= 120 files) must pack into bounded balanced batches rather
    // than spawning 150+ small processes that repeatedly re-import bridging headers.
    assert!(
        batches.len() <= 48,
        "expected <= 48 balanced batches for 600 files, got {}",
        batches.len()
    );
    let mut seen: Vec<usize> = batches.iter().flatten().copied().collect();
    seen.sort();
    assert_eq!(seen, (0..600).collect::<Vec<_>>());
}

#[test]
fn dir_tree_stat_signature_excluding_ignores_excluded_top_level_entries() {
    let td = tempfile::tempdir().unwrap();
    let app = td.path().join("Demo.app");
    fs::create_dir_all(app.join("_CodeSignature")).unwrap();
    fs::create_dir_all(app.join("Models")).unwrap();
    fs::write(app.join("Demo"), b"exec-v1").unwrap();
    fs::write(app.join("_CodeSignature/CodeResources"), b"<plist/>").unwrap();
    fs::write(app.join("Models/weights.bin"), b"weights").unwrap();

    let skip = ["Demo", "_CodeSignature"];
    let sig1 = dir_tree_stat_signature_excluding(&app, &skip);
    // Mutating the executable and CodeResources must NOT change the non-exec signature
    fs::write(app.join("Demo"), b"exec-v2-longer-binary").unwrap();
    fs::write(
        app.join("_CodeSignature/CodeResources"),
        b"<plist>v2</plist>",
    )
    .unwrap();
    let sig2 = dir_tree_stat_signature_excluding(&app, &skip);
    assert_eq!(sig1, sig2);

    // Adding a new resource file MUST change the non-exec signature
    fs::write(app.join("Models/extra.bin"), b"new").unwrap();
    let sig3 = dir_tree_stat_signature_excluding(&app, &skip);
    assert_ne!(sig1, sig3);

    // Overwriting an existing file in place with an OLDER mtime (`cp -p` / `rsync -t` simulation)
    // leaves `count` and `max_ns` unchanged, yet MUST still change `DirTreeStatSig`!
    let older_mtime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
    let weights_path = app.join("Models/weights.bin");
    fs::write(&weights_path, b"weights-modified").unwrap();
    fs::File::options()
        .write(true)
        .open(&weights_path)
        .unwrap()
        .set_modified(older_mtime)
        .unwrap();
    let sig4 = dir_tree_stat_signature_excluding(&app, &skip);
    assert_eq!(sig3.count, sig4.count);
    assert_eq!(sig3.max_ns, sig4.max_ns);
    assert_ne!(
        sig3, sig4,
        "in-place overwrite with older mtime must still invalidate DirTreeStatSig"
    );
}

#[test]
fn local_obj_stamp_reuse_never_reuses_stale_obj_across_layout_edit_and_revert() {
    let td = tempfile::tempdir().unwrap();
    let objs_dir = td.path().join("objs");
    fs::create_dir_all(&objs_dir).unwrap();
    let obj_a = objs_dir.join("A.o");
    let obj_b = objs_dir.join("B.o");

    let base_env = "base-env-digest";
    let intra_q = "intra-iface-baseline-sq";
    let intra_q2 = "intra-iface-layout-edit-sq2";
    let env_sq = finalize_2pass_local_env_hex(base_env, intra_q);
    let env_sq2 = finalize_2pass_local_env_hex(base_env, intra_q2);
    assert_ne!(env_sq, env_sq2);

    let hash_a = "sha-a-unchanged";
    let hash_b_v1 = "sha-b-v1";
    let obj_key_a_sq = "obj-key-a-for-sq";
    let obj_key_a_sq2 = "obj-key-a-for-sq2";
    let obj_key_b_sq = "obj-key-b-for-sq";

    // Step 1: Baseline `S_Q` writes A.o + B.o with exact `obj_key` and `intra_q`.
    fs::write(&obj_a, b"OBJ_A_SQ").unwrap();
    fs::write(&obj_b, b"OBJ_B_SQ").unwrap();
    let stamp_a = crate::local_stamp::LocalStamp::file(&obj_a).unwrap();
    let stamp_b = crate::local_stamp::LocalStamp::file(&obj_b).unwrap();
    let mut state = SwiftIncState {
        frontend_2pass_env_hex: Some(env_sq.clone()),
        ..Default::default()
    };
    state.obj_stamps.insert(
        "objs/A.o".into(),
        LocalObjStamp {
            file_hash: hash_a.into(),
            obj_key: obj_key_a_sq.into(),
            stamp: stamp_a,
        },
    );
    state.obj_stamps.insert(
        "objs/B.o".into(),
        LocalObjStamp {
            file_hash: hash_b_v1.into(),
            obj_key: obj_key_b_sq.into(),
            stamp: stamp_b,
        },
    );
    assert!(local_obj_stamp_matches(
        &state,
        Some(&env_sq),
        "objs/A.o",
        &obj_a,
        hash_a,
        obj_key_a_sq
    ));

    // Step 2: Partial-miss layout edit compiles A.o against `S_Q2` (different struct layout, same
    // A.swift hash!) and clears `obj_stamps` + `frontend_2pass_env_hex` when snapshot isn't
    // refreshed. Even if a subsequent build had recorded `obj_key_a_sq2` under `env_sq2` (or even
    // hypothetically under the same `env_sq`), Step 3 reverting B + body-editing B against baseline
    // `S_Q` (requiring `obj_key_a_sq`) MUST NEVER reuse the stale local A.o!
    fs::write(&obj_a, b"OBJ_A_Q2").unwrap();
    let stamp_a2 = crate::local_stamp::LocalStamp::file(&obj_a).unwrap();

    // Case 2a: Partial-miss cleared stamps (standard behavior).
    let state_cleared = SwiftIncState::default();
    assert!(!local_obj_stamp_matches(
        &state_cleared,
        Some(&env_sq),
        "objs/A.o",
        &obj_a,
        hash_a,
        obj_key_a_sq
    ));

    // Case 2b: Different `intra_module_iface_digest` (`env_sq2` vs `env_sq`) rejects reuse.
    let mut state_sq2 = SwiftIncState {
        frontend_2pass_env_hex: Some(env_sq2),
        ..Default::default()
    };
    state_sq2.obj_stamps.insert(
        "objs/A.o".into(),
        LocalObjStamp {
            file_hash: hash_a.into(),
            obj_key: obj_key_a_sq2.into(),
            stamp: stamp_a2,
        },
    );
    assert!(!local_obj_stamp_matches(
        &state_sq2,
        Some(&env_sq),
        "objs/A.o",
        &obj_a,
        hash_a,
        obj_key_a_sq
    ));

    // Case 2c: Even if `frontend_2pass_env_hex` matched `env_sq`, mismatched `obj_key` rejects!
    state_sq2.frontend_2pass_env_hex = Some(env_sq.clone());
    assert!(!local_obj_stamp_matches(
        &state_sq2,
        Some(&env_sq),
        "objs/A.o",
        &obj_a,
        hash_a,
        obj_key_a_sq
    ));
}

#[test]
fn append_dedup_plugin_args_prevents_duplicate_plugin_paths() {
    let mut dst = vec![
        "-plugin-path".to_string(),
        "/tc/lib/swift/host/plugins".to_string(),
    ];
    let extra = vec![
        "-external-plugin-path".to_string(),
        "/plat/plugins#/plat/swift-plugin-server".to_string(),
        "-plugin-path".to_string(),
        "/tc/lib/swift/host/plugins".to_string(),
    ];
    append_dedup_plugin_args(&mut dst, &extra);
    assert_eq!(
        dst,
        vec![
            "-plugin-path",
            "/tc/lib/swift/host/plugins",
            "-external-plugin-path",
            "/plat/plugins#/plat/swift-plugin-server",
        ]
    );
}

fn write_test_mobileprovision_cms(
    path: &Path,
    team_id: &str,
    app_id_suffix: &str,
    get_task_allow: bool,
    app_groups: &[&str],
) {
    let mut ent = Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        PlistValue::String(format!("{team_id}.{app_id_suffix}")),
    );
    ent.insert(
        "com.apple.developer.team-identifier".into(),
        PlistValue::String(team_id.into()),
    );
    ent.insert("get-task-allow".into(), PlistValue::Boolean(get_task_allow));
    ent.insert(
        "aps-environment".into(),
        PlistValue::String("development".into()),
    );
    if !app_groups.is_empty() {
        ent.insert(
            "com.apple.security.application-groups".into(),
            PlistValue::Array(
                app_groups
                    .iter()
                    .map(|g| PlistValue::String((*g).into()))
                    .collect(),
            ),
        );
    }

    let now = std::time::SystemTime::now();
    let mut pl = Dictionary::new();
    pl.insert(
        "Name".into(),
        PlistValue::String(format!("Direct Test Dev {app_id_suffix}")),
    );
    pl.insert(
        "TeamIdentifier".into(),
        PlistValue::Array(vec![PlistValue::String(team_id.into())]),
    );
    pl.insert(
        "ProvisionedDevices".into(),
        PlistValue::Array(vec![PlistValue::String("00008130-0000000000000001".into())]),
    );
    pl.insert(
        "CreationDate".into(),
        PlistValue::Date(plist::Date::from(
            now.checked_sub(Duration::from_secs(60)).unwrap_or(now),
        )),
    );
    pl.insert(
        "ExpirationDate".into(),
        PlistValue::Date(plist::Date::from(now + Duration::from_secs(86_400))),
    );
    pl.insert("Entitlements".into(), PlistValue::Dictionary(ent));

    let mut xml = Vec::new();
    PlistValue::Dictionary(pl).to_writer_xml(&mut xml).unwrap();
    let cms = xcloom_test_support::cms_signed_data(&xml);
    fs::write(path, cms).unwrap();
}

#[test]
fn preflight_direct_macos_eligibility_selects_direct_or_reports_explicit_fallback() {
    let td = tempfile::tempdir().unwrap();

    let make_xcodegen_repo = |name: &str, extra_yaml: &str, extra_files: &[(&str, &str)]| {
        let repo = td.path().join(name);
        fs::create_dir_all(repo.join("Sources")).unwrap();
        fs::write(
            repo.join("Sources/App.swift"),
            "@main struct Demo { static func main() {} }\n",
        )
        .unwrap();
        for (rel, body) in extra_files {
            let full = repo.join(rel);
            if let Some(p) = full.parent() {
                fs::create_dir_all(p).unwrap();
            }
            fs::write(full, body).unwrap();
        }
        let yaml = format!(
            "name: Demo\ntargets:\n  Demo:\n    type: application\n    platform: iOS\n    deploymentTarget: \"17.0\"\n    sources:\n      - path: Sources\n    settings:\n      base:\n        PRODUCT_BUNDLE_IDENTIFIER: com.example.demo\n{extra_yaml}"
        );
        fs::write(repo.join("project.yml"), yaml).unwrap();
        repo
    };

    // 1. Clean XcodeGen Debug iOS Simulator project -> Eligible!
    let clean = make_xcodegen_repo("clean", "", &[]);
    assert_eq!(
        preflight_direct_macos_eligibility(
            &clean,
            None,
            "Demo",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeGen
        }
    );

    // 2. Physical `ios` device without direct signing material -> explicit fallback;
    //    WITH direct signing material -> Eligible!
    match preflight_direct_macos_eligibility(
        &clean,
        None,
        "Demo",
        ApplePlatform::Ios,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    ) {
        DirectAutoPreflight::Fallback { reason } => {
            assert!(reason.contains("iphoneos"), "unexpected reason: {reason}");
        }
        other => panic!("expected fallback for unsigned iphoneos, got {other:?}"),
    }
    assert_eq!(
        preflight_direct_macos_eligibility(
            &clean,
            None,
            "Demo",
            ApplePlatform::Ios,
            "Debug",
            "build",
            false,
            true,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeGen
        }
    );

    // 3. Release configuration for local build -> Eligible; archive mode -> explicit fallback.
    assert_eq!(
        preflight_direct_macos_eligibility(
            &clean,
            None,
            "Demo",
            ApplePlatform::IosSimulator,
            "Release",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeGen
        }
    );
    assert!(matches!(
        preflight_direct_macos_eligibility(
            &clean,
            None,
            "Demo",
            ApplePlatform::IosSimulator,
            "Debug",
            "archive",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Fallback { reason } if reason.contains("archive")
    ));

    // A resource that needs one of Xcode's compilers is eligible when the tool is installed,
    // and falls back naming the tool when it is not (Linux, or a Mac without Xcode).
    let expect_tool_verdict = |verdict: DirectAutoPreflight, has_tool: bool, tool: &str| {
        if has_tool {
            assert_eq!(
                verdict,
                DirectAutoPreflight::Eligible {
                    project_kind: LinuxProjectKind::XcodeGen,
                }
            );
        } else {
            assert!(
                matches!(verdict, DirectAutoPreflight::Fallback { ref reason } if reason.contains(tool)),
                "expected a {tool} availability fallback without Xcode, got {verdict:?}"
            );
        }
    };

    // 4. `.storyboard` -> Eligible (compiled & linked natively via `ibtool`).
    let with_sb = make_xcodegen_repo(
        "with_storyboard",
        "",
        &[("Sources/Base.lproj/Main.storyboard", "<document/>")],
    );
    expect_tool_verdict(
        preflight_direct_macos_eligibility(
            &with_sb,
            None,
            "Demo",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        super::toolchain::developer_dir_has_ibtool(None),
        "ibtool",
    );

    // 5. Core Data `.xcdatamodeld` (`momc`) and `.xcmappingmodel` (`mapc`):
    //    both are eligible when Xcode's tool exists in DEVELOPER_DIR; `.xcmappingmodel` falls
    //    back cleanly when `mapc` is unavailable (e.g. Linux CI without Xcode).
    let with_cd = make_xcodegen_repo(
        "with_coredata",
        "",
        &[(
            "Sources/Data.xcdatamodeld/Data.xcdatamodel/contents",
            "<model/>",
        )],
    );
    expect_tool_verdict(
        preflight_direct_macos_eligibility(
            &with_cd,
            None,
            "Demo",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        super::toolchain::developer_dir_has_momc(None),
        "momc",
    );
    let with_mapping = make_xcodegen_repo(
        "with_coredata_mapping",
        "",
        &[("Sources/Migrate.xcmappingmodel/xcmapping.xml", "<mapping/>")],
    );
    let mapping_verdict = preflight_direct_macos_eligibility(
        &with_mapping,
        None,
        "Demo",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    if super::toolchain::developer_dir_has_mapc(None) {
        assert_eq!(
            mapping_verdict,
            DirectAutoPreflight::Eligible {
                project_kind: LinuxProjectKind::XcodeGen,
            }
        );
    } else {
        assert!(
            matches!(
                mapping_verdict,
                DirectAutoPreflight::Fallback { ref reason } if reason.contains("mapc")
            ),
            "expected mapc availability fallback when Xcode is absent, got {mapping_verdict:?}"
        );
    }

    // 6. `.intentdefinition` -> Eligible when `intentbuilderc` is present, else Fallback.
    let with_intent = make_xcodegen_repo(
        "with_intent",
        "",
        &[("Sources/Actions.intentdefinition", "<plist/>")],
    );
    let intent_verdict = preflight_direct_macos_eligibility(
        &with_intent,
        None,
        "Demo",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    if super::toolchain::developer_dir_has_intentbuilderc(None) {
        assert_eq!(
            intent_verdict,
            DirectAutoPreflight::Eligible {
                project_kind: LinuxProjectKind::XcodeGen,
            }
        );
    } else {
        assert!(
            matches!(
                intent_verdict,
                DirectAutoPreflight::Fallback { ref reason }
                    if reason.to_ascii_lowercase().contains("intent")
            ),
            "expected intentbuilderc fallback when Xcode is absent, got {intent_verdict:?}"
        );
    }

    // 7. Script phase: allowed in trusted local Debug, falls back under `--untrusted-pr`.
    let with_script = make_xcodegen_repo(
        "with_script",
        "    postBuildScripts:\n      - name: Stamp\n        script: echo hi\n",
        &[],
    );
    assert_eq!(
        preflight_direct_macos_eligibility(
            &with_script,
            None,
            "Demo",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeGen
        }
    );
    assert!(matches!(
        preflight_direct_macos_eligibility(
            &with_script,
            None,
            "Demo",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            true,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Fallback { reason } if reason.contains("--untrusted-pr")
    ));

    // 8. CocoaPods `Podfile` and standalone `Package.swift` -> explicit fallback.
    let with_pods = make_xcodegen_repo("with_pods", "", &[("Podfile", "platform :ios, '17.0'\n")]);
    assert!(matches!(
        preflight_direct_macos_eligibility(
            &with_pods,
            None,
            "Demo",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Fallback { reason } if reason.contains("CocoaPods")
    ));

    let spm_only = td.path().join("spm_only");
    fs::create_dir_all(spm_only.join("Sources/Lib")).unwrap();
    fs::write(
        spm_only.join("Package.swift"),
            "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"Lib\")\n",
    )
    .unwrap();
    fs::write(spm_only.join("Sources/Lib/Lib.swift"), "public let x = 1\n").unwrap();
    assert!(matches!(
        preflight_direct_macos_eligibility(
            &spm_only,
            None,
            "Lib",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Fallback { reason } if reason.contains("Package.swift")
    ));
}

#[test]
fn resolve_bundle_entitlements_and_profile_selection_for_device_and_simulator() {
    let td = tempfile::tempdir().unwrap();
    let wild_p = td.path().join("wildcard.mobileprovision");
    let exact_p = td.path().join("exact.mobileprovision");
    write_test_mobileprovision_cms(
        &wild_p,
        "TESTTEAM99",
        "com.example.*",
        true,
        &["group.com.example.wild"],
    );
    write_test_mobileprovision_cms(
        &exact_p,
        "TESTTEAM99",
        "com.example.directdev",
        true,
        &["TESTTEAM99.group.com.example.directdev"],
    );

    let profiles = collect_candidate_profiles(&[wild_p, exact_p], &[]).unwrap();
    let picked_main = xcloom_sign::profile::select_best_profile(
        &profiles,
        &xcloom_sign::profile::ProfileSelectionCriteria {
            bundle_id: "com.example.directdev",
            team_id: Some("TESTTEAM99"),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        picked_main.bundle_id_without_team().as_deref(),
        Some("com.example.directdev"),
        "exact bundle ID profile must beat wildcard profile"
    );
    let picked_ext = xcloom_sign::profile::select_best_profile(
        &profiles,
        &xcloom_sign::profile::ProfileSelectionCriteria {
            bundle_id: "com.example.directdev.widget",
            team_id: Some("TESTTEAM99"),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        picked_ext.bundle_id_without_team().as_deref(),
        Some("com.example.*")
    );

    let mut explicit = Dictionary::new();
    explicit.insert(
        "aps-environment".into(),
        PlistValue::String("development".into()),
    );
    explicit.insert(
        "com.apple.security.application-groups".into(),
        PlistValue::Array(vec![PlistValue::String(
            "$(AppIdentifierPrefix)group.$(PRODUCT_BUNDLE_IDENTIFIER)".into(),
        )]),
    );

    // Device (`ApplePlatform::Ios`) merges profile entitlements + expanded explicit entitlements.
    let dev_ent = resolve_bundle_entitlements_for_platform(
        Some(explicit.clone()),
        Some(picked_main),
        "TESTTEAM99",
        "com.example.directdev",
        ApplePlatform::Ios,
    )
    .unwrap();
    assert_eq!(
        dev_ent.get("aps-environment").and_then(|v| v.as_string()),
        Some("development")
    );
    assert_eq!(
        dev_ent.get("get-task-allow").and_then(|v| v.as_boolean()),
        Some(true)
    );
    assert_eq!(
        dev_ent
            .get("application-identifier")
            .and_then(|v| v.as_string()),
        Some("TESTTEAM99.com.example.directdev")
    );
    assert_eq!(
        dev_ent
            .get("com.apple.security.application-groups")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.as_string()),
        Some("TESTTEAM99.group.com.example.directdev")
    );

    // Simulator strips all device-restricted entitlements for AMFI safety while returning an
    // explicit empty dict so ad-hoc signing emits the DER entitlements slot (`0xfade7172`).
    let sim_ent = resolve_bundle_entitlements_for_platform(
        Some(explicit),
        Some(picked_main),
        "TESTTEAM99",
        "com.example.directdev",
        ApplePlatform::IosSimulator,
    )
    .expect("simulator signing emits explicit empty entitlements dict for DER slot");
    assert!(sim_ent.is_empty());
}

#[test]
fn resolve_bundle_entitlements_preserves_strict_subset_against_wider_profile() {
    let mut profile_ent = Dictionary::new();
    profile_ent.insert(
        "application-identifier".into(),
        PlistValue::String("TESTTEAM99.com.example.strict".into()),
    );
    profile_ent.insert(
        "com.apple.developer.team-identifier".into(),
        PlistValue::String("TESTTEAM99".into()),
    );
    profile_ent.insert("get-task-allow".into(), PlistValue::Boolean(false));
    profile_ent.insert(
        "com.apple.security.application-groups".into(),
        PlistValue::Array(vec![
            PlistValue::String("group.com.example.shared".into()),
            PlistValue::String("group.com.example.unused".into()),
        ]),
    );
    profile_ent.insert(
        "com.apple.developer.associated-domains".into(),
        PlistValue::Array(vec![PlistValue::String(
            "applinks:unused.example.com".into(),
        )]),
    );
    let profile = xcloom_sign::ProvisioningProfileMeta {
        raw_bytes: Vec::new(),
        uuid: "strict-subset-test-profile".into(),
        name: "Strict Subset Test".into(),
        team_id: "TESTTEAM99".into(),
        app_id_prefix: "TESTTEAM99".into(),
        app_id_pattern: "TESTTEAM99.com.example.strict".into(),
        bundle_id_pattern: "com.example.strict".into(),
        creation_unix: None,
        expiration_unix: i64::MAX,
        cert_sha256s: Vec::new(),
        provisioned_udids: Vec::new(),
        provisions_all_devices: false,
        profile_channel: xcloom_sign::profile::ProfileChannel::AppStore,
        entitlements: profile_ent,
    };

    let mut explicit = Dictionary::new();
    explicit.insert(
        "com.apple.security.application-groups".into(),
        PlistValue::Array(vec![PlistValue::String("group.com.example.shared".into())]),
    );

    let resolved = resolve_bundle_entitlements_for_platform(
        Some(explicit),
        Some(&profile),
        "TESTTEAM99",
        "com.example.strict",
        ApplePlatform::Ios,
    )
    .expect("device entitlements resolved");

    let groups: Vec<&str> = resolved
        .get("com.apple.security.application-groups")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_string())
        .collect();
    assert_eq!(groups, vec!["group.com.example.shared"]);
    assert!(
        !resolved.contains_key("com.apple.developer.associated-domains"),
        "explicit strict-subset entitlements must not inherit unrequested associated-domains from wider profile"
    );
    assert_eq!(
        resolved
            .get("application-identifier")
            .and_then(|v| v.as_string()),
        Some("TESTTEAM99.com.example.strict")
    );
    assert_eq!(
        resolved
            .get("com.apple.developer.team-identifier")
            .and_then(|v| v.as_string()),
        Some("TESTTEAM99")
    );
}

#[test]
fn direct_hot_dylib_rejects_explicit_platform_mismatch_without_silent_fallback() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let work = td.path().join("work");
    fs::create_dir_all(repo.join("App")).unwrap();
    fs::create_dir_all(&work).unwrap();
    let swift_file = repo.join("App/Main.swift");
    fs::write(&swift_file, "public let marker = 1\n").unwrap();

    let idx = DirectHotIndex {
        version: 1,
        source_root: repo.canonicalize().unwrap(),
        developer_dir: PathBuf::from("/Applications/Xcode.app/Contents/Developer"),
        sdk_path: PathBuf::from("/Applications/Xcode.app/Contents/Developer/Platforms/iPhoneSimulator.platform/Developer/SDKs/iPhoneSimulator.sdk"),
        sdk_version: "18.0".into(),
        default_platform: "ios-simulator".into(),
        shared_module_cache: td.path().join("cache/mc"),
        targets: vec![DirectHotTargetEntry {
            target_name: "Demo".into(),
            module_name: "Demo".into(),
            triple: "arm64-apple-ios17.0-simulator".into(),
            platform: "ios-simulator".into(),
            min_os: "17.0".into(),
            sdk_path: None,
            sdk_version: None,
            is_appex: false,
            swift_files_rel: vec!["App/Main.swift".into()],
            app_bundle_path: work.join("Demo.app"),
            executable_path: work.join("Demo.app/Demo"),
            enable_testability: true,
            ..Default::default()
        }],
        ..DirectHotIndex::default()
    };
    fs::write(
        work.join("hot-index.json"),
        serde_json::to_vec_pretty(&idx).unwrap(),
    )
    .unwrap();

    let err = build_direct_hot_dylib(&DirectHotPatchOptions {
        run: Default::default(),
        work_dir: work,
        file_path: swift_file,
        scheme_or_target: None,
        platform: Some("ios".into()),
        out_dylib: None,
        developer_dir: None,
        team_id: String::new(),
        signing_material: SigningMaterial::AdHoc,
    })
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("platform 'ios'")
            && err.contains("xcloom build --local --platform ios --engine direct"),
        "explicit platform mismatch must fail with actionable platform message, got: {err}"
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn direct_macos_iphoneos_arm64_device_build_ipa_preflight_and_hot_dylib() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("DirectDeviceRepo");
    fs::create_dir_all(repo.join("App")).unwrap();
    fs::create_dir_all(repo.join("Widget")).unwrap();

    fs::write(
        repo.join("App/App.swift"),
        r#"import Foundation

public dynamic func directDeviceBanner() -> String {
    "direct-ios-device-v1"
}

@main
struct DirectDeviceAppMain {
    static func main() {
        _ = directDeviceBanner()
    }
}
"#,
    )
    .unwrap();

    fs::write(
        repo.join("Widget/WidgetEntry.swift"),
        r#"import Foundation

public func directWidgetSummary() -> String {
    "direct-widget-v1"
}
"#,
    )
    .unwrap();

    fs::write(
        repo.join("App/DirectDeviceApp.entitlements"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>aps-environment</key>
    <string>development</string>
    <key>com.apple.security.application-groups</key>
    <array>
        <string>$(AppIdentifierPrefix)group.com.example.directdev</string>
    </array>
</dict>
</plist>
"#,
    )
    .unwrap();

    fs::write(
        repo.join("Widget/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>NSExtension</key>
    <dict>
        <key>NSExtensionPointIdentifier</key>
        <string>com.apple.widgetkit-extension</string>
    </dict>
</dict>
</plist>
"#,
    )
    .unwrap();

    fs::write(
        repo.join("project.yml"),
        r#"name: DirectDeviceApp
targets:
  DirectDeviceApp:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources:
      - path: App
    dependencies:
      - target: DirectWidget
        embed: true
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.example.directdev
        MARKETING_VERSION: "1.0"
        CURRENT_PROJECT_VERSION: "1"
        GENERATE_INFOPLIST_FILE: YES
        CODE_SIGN_ENTITLEMENTS: App/DirectDeviceApp.entitlements
  DirectWidget:
    type: app-extension
    platform: iOS
    deploymentTarget: "17.0"
    sources:
      - path: Widget
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.example.directdev.widget
        MARKETING_VERSION: "1.0"
        CURRENT_PROJECT_VERSION: "1"
        GENERATE_INFOPLIST_FILE: YES
        INFOPLIST_FILE: Widget/Info.plist
"#,
    )
    .unwrap();

    // Hermetic `.p12` + `.mobileprovision` fixtures in TempDir (zero host Keychain / ASC touch).
    let ca_key = xcloom_sign::der_cms::CodeSignPrivateKey::test_fixture_rsa_2048(1);
    let leaf_key = xcloom_sign::der_cms::CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let wwdr =
        xcloom_sign::der_cms::extract_x509_meta(xcloom_sign::apple_ca::EMBEDDED_APPLE_CA_DERS[4])
            .unwrap();
    let subj = xcloom_sign::der_cms::build_x500_name_cn("Apple Development: Test", "US");
    let spki = leaf_key.public_key_spki_der().unwrap();
    let cert_der = xcloom_sign::der_cms::build_x509_certificate_der(
        1,
        &wwdr.subject_tlv,
        &subj,
        &spki,
        &ca_key,
        false,
    )
    .unwrap();
    let p12_bytes =
        xcloom_sign::der_cms::export_pkcs12_bundle(&leaf_key, &[cert_der], "dev-p12-pass", "dev")
            .unwrap();
    let p12_path = td.path().join("dev.p12");
    fs::write(&p12_path, p12_bytes).unwrap();

    let main_prof = td.path().join("main.mobileprovision");
    let ext_prof = td.path().join("widget.mobileprovision");
    write_test_mobileprovision_cms(
        &main_prof,
        "TESTTEAM99",
        "com.example.directdev",
        true,
        &["TESTTEAM99.group.com.example.directdev"],
    );
    write_test_mobileprovision_cms(
        &ext_prof,
        "TESTTEAM99",
        "com.example.directdev.widget",
        true,
        &["TESTTEAM99.group.com.example.directdev"],
    );

    let signing_mat = SigningMaterial::from_p12_file(&p12_path, "dev-p12-pass", None).unwrap();
    let work_dir = td.path().join("work");
    let cache_dir = td.path().join("cache");
    let out_ipa = td.path().join("DirectDeviceApp.ipa");

    let mut opts = MacosDirectBuildOptions::new(&repo, &work_dir, &cache_dir);
    opts.scheme_or_target = Some("DirectDeviceApp".into());
    opts.platform = ApplePlatform::Ios;
    opts.configuration = "Debug".into();
    opts.team_id = "TESTTEAM99".into();
    opts.signing_material = signing_mat.clone();
    opts.profile_path = Some(main_prof);
    opts.extension_profile_paths = vec![ext_prof];
    opts.output_ipa = Some(out_ipa.clone());

    let res = build_macos_direct(&opts).expect("iphoneos arm64 direct build must succeed");
    assert_eq!(res.platform, "ios");
    assert!(res.app_path.is_dir());
    assert_eq!(res.ipa_path.as_deref(), Some(out_ipa.as_path()));
    assert!(out_ipa.is_file());
    assert!(res
        .embedded_profile_bundle_ids
        .contains(&"com.example.directdev".to_string()));
    assert!(res
        .embedded_profile_bundle_ids
        .contains(&"com.example.directdev.widget".to_string()));

    // Verify Mach-O slices are arm64 + PLATFORM_IOS (2) for both app and appex.
    let main_bin = res.app_path.join("DirectDeviceApp");
    let ext_dir = res.app_path.join("PlugIns/DirectWidget.appex");
    let ext_bin = ext_dir.join("DirectWidget");
    assert!(res.app_path.join("embedded.mobileprovision").is_file());
    assert!(ext_dir.join("embedded.mobileprovision").is_file());

    let main_archs = xcloom_core::macho::macho_file_archs(&main_bin).unwrap();
    assert!(
        main_archs.iter().any(|a| a.starts_with("arm64")),
        "archs={main_archs:?}"
    );
    let main_bvs = xcloom_core::macho::macho_file_build_versions(&main_bin).unwrap();
    assert!(
        main_bvs
            .iter()
            .all(|b| b.platform_id == xcloom_core::macho::PLATFORM_IOS),
        "main app must target iphoneos PLATFORM_IOS: {main_bvs:?}"
    );
    let ext_bvs = xcloom_core::macho::macho_file_build_versions(&ext_bin).unwrap();
    assert!(
        ext_bvs
            .iter()
            .all(|b| b.platform_id == xcloom_core::macho::PLATFORM_IOS),
        "appex must target iphoneos PLATFORM_IOS: {ext_bvs:?}"
    );

    // Verify pure-Rust signatures & preserved real device entitlements (NOT stripped!).
    let main_sig = xcloom_sign::verify_signature_pure(&res.app_path).unwrap();
    assert!(main_sig.valid, "main app signature invalid: {main_sig:?}");
    let ext_sig = xcloom_sign::verify_signature_pure(&ext_dir).unwrap();
    assert!(ext_sig.valid, "appex signature invalid: {ext_sig:?}");

    let embedded_ent =
        xcloom_sign::read_embedded_entitlements(&res.app_path).expect("device entitlements");
    assert_eq!(
        embedded_ent
            .get("aps-environment")
            .and_then(|v| v.as_string()),
        Some("development")
    );
    assert_eq!(
        embedded_ent
            .get("get-task-allow")
            .and_then(|v| v.as_boolean()),
        Some(true)
    );
    assert_eq!(
        embedded_ent
            .get("application-identifier")
            .and_then(|v| v.as_string()),
        Some("TESTTEAM99.com.example.directdev")
    );
    assert_eq!(
        embedded_ent
            .get("com.apple.security.application-groups")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|v| v.as_string()),
        Some("TESTTEAM99.group.com.example.directdev")
    );

    // Run real `xcloom preflight --method development` against the packaged `.ipa`!
    let preflight = xcloom_pack::preflight_artifact(&out_ipa, "development")
        .expect("preflight_artifact on direct iphoneos IPA");
    assert!(
        preflight.ok,
        "iphoneos direct IPA failed development preflight: {:?}",
        preflight.issues
    );
    assert!(
        preflight.issues.iter().all(|i| i.severity != "error"),
        "unexpected development preflight errors: {:?}",
        preflight.issues
    );

    // Edit Swift file and build a signed `iphoneos` `arm64` hot-patch `.dylib`!
    fs::write(
        repo.join("App/App.swift"),
        r#"import Foundation

public dynamic func directDeviceBanner() -> String {
    "direct-ios-device-v2-hot"
}

@main
struct DirectDeviceAppMain {
    static func main() {
        _ = directDeviceBanner()
    }
}
"#,
    )
    .unwrap();
    let hot_dylib = td.path().join("patch_ios.dylib");
    let hot_res = build_direct_hot_dylib(&DirectHotPatchOptions {
        run: Default::default(),
        work_dir: work_dir.clone(),
        file_path: repo.join("App/App.swift"),
        scheme_or_target: Some("DirectDeviceApp".into()),
        platform: Some("ios".into()),
        out_dylib: Some(hot_dylib.clone()),
        developer_dir: None,
        team_id: "TESTTEAM99".into(),
        signing_material: signing_mat,
    })
    .expect("direct hot --platform ios must compile and sign arm64 iphoneos dylib");
    assert_eq!(hot_res.platform, "ios");
    assert!(hot_dylib.is_file());
    let hot_bvs = xcloom_core::macho::macho_file_build_versions(&hot_dylib).unwrap();
    assert!(
        hot_bvs
            .iter()
            .all(|b| b.platform_id == xcloom_core::macho::PLATFORM_IOS),
        "hot dylib must target iphoneos PLATFORM_IOS: {hot_bvs:?}"
    );
    let hot_sig = xcloom_sign::verify_signature_pure(&hot_dylib).unwrap();
    assert!(
        hot_sig.valid,
        "signed iphoneos hot dylib must verify: {hot_sig:?}"
    );
}

#[test]
fn resolve_swift_and_clang_opt_flags_honor_release_and_build_settings() {
    let empty = BTreeMap::new();
    assert_eq!(resolve_swift_opt_flag(&empty, true), "-Onone");
    assert_eq!(resolve_swift_opt_flag(&empty, false), "-O");
    assert_eq!(resolve_clang_opt_flag(&empty, true), "-O0");
    assert_eq!(resolve_clang_opt_flag(&empty, false), "-O2");

    let mut custom = BTreeMap::new();
    custom.insert("SWIFT_OPTIMIZATION_LEVEL".into(), "-Osize".into());
    custom.insert("GCC_OPTIMIZATION_LEVEL".into(), "s".into());
    assert_eq!(resolve_swift_opt_flag(&custom, false), "-Osize");
    assert_eq!(resolve_clang_opt_flag(&custom, false), "-Os");

    custom.insert("GCC_OPTIMIZATION_LEVEL".into(), "fast".into());
    assert_eq!(resolve_clang_opt_flag(&custom, false), "-Ofast");
    custom.insert("GCC_OPTIMIZATION_LEVEL".into(), "0".into());
    assert_eq!(resolve_clang_opt_flag(&custom, false), "-O0");
}

#[test]
fn coredata_model_parsing_pbxproj_xcversiongroup_and_xcodegen() {
    let td = tempfile::tempdir().unwrap();
    // 1. XcodeGen project.yml with `.xcdatamodeld`
    let yg_repo = td.path().join("YgCoreData");
    fs::create_dir_all(yg_repo.join("App/Store.xcdatamodeld/Store.xcdatamodel")).unwrap();
    fs::write(yg_repo.join("App/App.swift"), "import Foundation\n").unwrap();
    fs::write(
        yg_repo.join("App/Store.xcdatamodeld/Store.xcdatamodel/contents"),
        "<model/>",
    )
    .unwrap();
    fs::write(
        yg_repo.join("project.yml"),
            "name: YgCoreData\ntargets:\n  App:\n    type: application\n    platform: iOS\n    sources: [App]\n    settings:\n      base:\n        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.ygcd\n",
    )
    .unwrap();
    let yg_proj =
        parse_xcodegen_file(&yg_repo.join("project.yml"), "Release", Some("26.0")).unwrap();
    let yg_app = yg_proj.select_application_target(Some("App")).unwrap();
    assert_eq!(yg_app.core_data_models.len(), 1);
    assert!(yg_app.core_data_models[0].ends_with("Store.xcdatamodeld"));

    // 2. `.xcodeproj` with `XCVersionGroup` referenced by `PBXSourcesBuildPhase`
    let pbx_repo = td.path().join("PbxCoreData");
    fs::create_dir_all(pbx_repo.join("Demo.xcodeproj")).unwrap();
    fs::create_dir_all(pbx_repo.join("Model.xcdatamodeld/Model.xcdatamodel")).unwrap();
    fs::write(pbx_repo.join("App.swift"), "import Foundation\n").unwrap();
    fs::write(
        pbx_repo.join("Model.xcdatamodeld/Model.xcdatamodel/contents"),
        "<model/>",
    )
    .unwrap();
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		0001 = { isa = PBXProject; mainGroup = 0002; buildConfigurationList = 0007; targets = ( 0005, ); };
		0002 = { isa = PBXGroup; children = ( 0003, 0010, ); sourceTree = "<group>"; };
		0003 = { isa = PBXFileReference; path = App.swift; sourceTree = "<group>"; };
		0010 = { isa = XCVersionGroup; children = ( 0011, ); currentVersion = 0011; path = Model.xcdatamodeld; sourceTree = "<group>"; versionGroupType = wrapper.xcdatamodel; };
		0011 = { isa = PBXFileReference; path = Model.xcdatamodel; sourceTree = "<group>"; };
		0012 = { isa = PBXBuildFile; fileRef = 0003; };
		0013 = { isa = PBXBuildFile; fileRef = 0010; };
		0004 = { isa = PBXSourcesBuildPhase; files = ( 0012, 0013, ); };
		0005 = { isa = PBXNativeTarget; name = Demo; productName = Demo; productType = "com.apple.product-type.application"; buildConfigurationList = 0007; buildPhases = ( 0004, ); dependencies = ( ); };
		0006 = { isa = XCBuildConfiguration; name = Release; buildSettings = { PRODUCT_NAME = Demo; PRODUCT_BUNDLE_IDENTIFIER = "io.xcloom.pbxcd"; IPHONEOS_DEPLOYMENT_TARGET = 17.0; }; };
		0007 = { isa = XCConfigurationList; buildConfigurations = ( 0006, ); defaultConfigurationName = Release; };
	};
	rootObject = 0001;
}
"#;
    fs::write(pbx_repo.join("Demo.xcodeproj/project.pbxproj"), pbx).unwrap();
    let pbx_proj = crate::pbxproj_build::PbxProject::parse_xcodeproj(
        &pbx_repo.join("Demo.xcodeproj"),
        "Release",
    )
    .unwrap();
    let pbx_app = pbx_proj.select_application_target(Some("Demo")).unwrap();
    assert_eq!(pbx_app.core_data_models.len(), 1);
    assert!(pbx_app.core_data_models[0].ends_with("Model.xcdatamodeld"));
}

/// A-2: the app and test preflights compare the specifications of the Xcode the build uses (the
/// developer and cache directories they are given) and fall back on a difference that reaches a
/// target. Every other fixture in this crate assumes the host Xcode matches the checked-in table
/// (`product_spec::live::test_specs`), so it behaves the same on every host Xcode.
#[test]
fn preflights_compare_the_build_xcode_specs_and_fall_back_on_drift() {
    use crate::product_spec::live::{test_specs, ActiveXcodeSpecs, OptionDrift, ToolOptionDrift};
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("DriftRepo");
    fs::create_dir_all(repo.join("App")).unwrap();
    fs::create_dir_all(repo.join("Tests")).unwrap();
    fs::write(repo.join("App/App.swift"), "import Foundation\n").unwrap();
    fs::write(repo.join("Tests/DriftTests.swift"), "import XCTest\n").unwrap();
    fs::write(
        repo.join("project.yml"),
        r#"name: DriftRepo
targets:
  App:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [App]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.drift
  DriftTests:
    type: bundle.unit-test
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Tests]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.drift.tests
"#,
    )
    .unwrap();
    let dev = td.path().join("Xcode.app/Contents/Developer");
    fs::create_dir_all(&dev).unwrap();
    let cache = td.path().join("cache");
    let app = || {
        preflight_direct_macos_eligibility_with_developer_dir(
            &repo,
            None,
            "App",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
            Some(&dev),
            None,
        )
    };
    let test = || {
        preflight_direct_macos_test_eligibility_with_specs(
            &repo,
            None,
            "DriftTests",
            ApplePlatform::IosSimulator,
            &[],
            true,
            None,
            &[],
            &std::collections::BTreeSet::new(),
            Some(&dev),
            Some(&cache),
        )
    };
    let eligible = DirectAutoPreflight::Eligible {
        project_kind: LinuxProjectKind::XcodeGen,
    };
    assert_eq!(app(), eligible);
    assert_eq!(test(), eligible);

    let drifted = ActiveXcodeSpecs::Compared {
        xcode_build: "99A1".into(),
        spec_sets: 1,
        options: 401,
        drift: vec![ToolOptionDrift {
            name: "CLANG_ENABLE_MODULES".into(),
            tool: "Clang".into(),
            drift: OptionDrift::Changed {
                table_default: "NO".into(),
                live_default: "YES".into(),
                table_tool: "Clang".into(),
                table_rule_hash: "0123456789abcdef".into(),
                live_rule_hash: "0123456789abcdef".into(),
            },
        }],
        spec_block_drift: Vec::new(),
    };
    let falls_back_on_drift = |pf: DirectAutoPreflight| match pf {
        DirectAutoPreflight::Fallback { reason } => assert!(
            reason.contains("xcode-spec-drift") && reason.contains("CLANG_ENABLE_MODULES (unset)"),
            "{reason}"
        ),
        other => panic!("expected an xcode-spec-drift fallback, got {other:?}"),
    };
    {
        let specs = test_specs::install(drifted.clone());
        falls_back_on_drift(app());
        assert_eq!(specs.calls(), [(Some(dev.clone()), None)]);
    }
    {
        let specs = test_specs::install(drifted);
        falls_back_on_drift(test());
        assert_eq!(specs.calls(), [(Some(dev.clone()), Some(cache.clone()))]);
    }
    assert_eq!(test(), eligible, "the installed specs outlived their guard");
}

#[test]
fn preflight_direct_macos_test_eligibility_verifies_unit_test_projects() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("UnitTestRepo");
    fs::create_dir_all(repo.join("Tests")).unwrap();
    fs::write(repo.join("Tests/DemoTests.swift"), "import XCTest\n").unwrap();
    fs::write(
        repo.join("project.yml"),
        r#"name: UnitTestRepo
targets:
  DemoTests:
    type: bundle.unit-test
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Tests]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.demotests
"#,
    )
    .unwrap();
    assert_eq!(
        preflight_direct_macos_test_eligibility(
            &repo,
            None,
            "DemoTests",
            ApplePlatform::IosSimulator,
            &[],
            true,
            None,
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeGen,
        }
    );

    let no_tests = td.path().join("NoTestsRepo");
    fs::create_dir_all(no_tests.join("App")).unwrap();
    fs::write(no_tests.join("App/App.swift"), "import Foundation\n").unwrap();
    fs::write(
        no_tests.join("project.yml"),
            "name: NoTests\ntargets:\n  App:\n    type: application\n    platform: iOS\n    sources: [App]\n    settings:\n      base:\n        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.notests\n",
    )
    .unwrap();
    assert!(matches!(
        preflight_direct_macos_test_eligibility(
            &no_tests,
            None,
            "App",
            ApplePlatform::IosSimulator,
            &[],
            true,
            None,
        ),
        DirectAutoPreflight::Fallback { reason } if reason.contains("unit-test")
    ));

    // Shell script phase on host app / dependency target: Eligible when `allow_run_scripts == true`,
    // clean Fallback when `allow_run_scripts == false` so `--engine auto` falls back to xcodebuild.
    let scripted = td.path().join("ScriptedTestRepo");
    fs::create_dir_all(scripted.join("App")).unwrap();
    fs::create_dir_all(scripted.join("Tests")).unwrap();
    fs::write(scripted.join("App/App.swift"), "import Foundation\n").unwrap();
    fs::write(scripted.join("Tests/DemoTests.swift"), "import XCTest\n").unwrap();
    fs::write(
        scripted.join("project.yml"),
        r#"name: ScriptedTestRepo
targets:
  HostApp:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [App]
    preBuildScripts:
      - name: GenerateBuildInfo
        script: "echo ok"
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.scriptedhost
  DemoTests:
    type: bundle.unit-test
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Tests]
    dependencies:
      - target: HostApp
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.scriptedtests
"#,
    )
    .unwrap();
    assert_eq!(
        preflight_direct_macos_test_eligibility(
            &scripted,
            None,
            "DemoTests",
            ApplePlatform::IosSimulator,
            &[],
            true,
            None,
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeGen,
        }
    );
    assert!(matches!(
        preflight_direct_macos_test_eligibility(
            &scripted,
            None,
            "DemoTests",
            ApplePlatform::IosSimulator,
            &[],
            false,
            None,
        ),
        DirectAutoPreflight::Fallback { reason }
            if reason.contains("GenerateBuildInfo") && reason.contains("allow_run_scripts")
    ));
}

#[test]
fn preflight_explicit_project_path_overrides_autodetect_with_two_xcodeprojs() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("DualProjRepo");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(repo.join("Tests")).unwrap();
    fs::write(repo.join("Sources/Main.swift"), "import Foundation\n").unwrap();
    fs::write(repo.join("Sources/Legacy.rcproject"), "<rc/>\n").unwrap();
    fs::write(repo.join("Tests/BetaTests.swift"), "import XCTest\n").unwrap();

    // `Alpha.xcodeproj` sorts first alphabetically: contains an unsupported `.rcproject`
    // and NO unit-test target, so auto-detect falls back on both build and test preflight.
    let alpha_xp = repo.join("Alpha.xcodeproj");
    fs::create_dir_all(&alpha_xp).unwrap();
    fs::write(
        alpha_xp.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/Main.swift; sourceTree = "<group>"; };
		F002 = {isa = PBXFileReference; lastKnownFileType = file.rcproject; path = Sources/Legacy.rcproject; sourceTree = "<group>"; };
		B001 = {isa = PBXBuildFile; fileRef = F001; };
		B002 = {isa = PBXBuildFile; fileRef = F002; };
		GRP = {isa = PBXGroup; children = (F001, F002,); sourceTree = "<group>"; };
		SRC = {isa = PBXSourcesBuildPhase; files = (B001, B002,); };
		CFG = {isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = Alpha; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.alpha; GENERATE_INFOPLIST_FILE = YES; }; };
		CL = {isa = XCConfigurationList; buildConfigurations = (CFG,); defaultConfigurationName = Debug; };
		APP = {isa = PBXNativeTarget; name = Alpha; productName = Alpha; productType = "com.apple.product-type.application"; buildConfigurationList = CL; buildPhases = (SRC,); dependencies = (); };
		PROJ = {isa = PBXProject; buildConfigurationList = CL; mainGroup = GRP; targets = (APP,); };
	};
	rootObject = PROJ;
}
"#,
    )
    .unwrap();

    // `Beta.xcodeproj` is clean and declares both an app target (`Beta`) and a unit-test target (`BetaTests`).
    let beta_xp = repo.join("Beta.xcodeproj");
    fs::create_dir_all(&beta_xp).unwrap();
    fs::write(
        beta_xp.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/Main.swift; sourceTree = "<group>"; };
		F002 = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Tests/BetaTests.swift; sourceTree = "<group>"; };
		B001 = {isa = PBXBuildFile; fileRef = F001; };
		B002 = {isa = PBXBuildFile; fileRef = F002; };
		GRP = {isa = PBXGroup; children = (F001, F002,); sourceTree = "<group>"; };
		SRC_APP = {isa = PBXSourcesBuildPhase; files = (B001,); };
		SRC_TST = {isa = PBXSourcesBuildPhase; files = (B002,); };
		CFG_APP = {isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = Beta; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.beta; GENERATE_INFOPLIST_FILE = YES; }; };
		CFG_TST = {isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = BetaTests; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.betatests; GENERATE_INFOPLIST_FILE = YES; }; };
		CL_APP = {isa = XCConfigurationList; buildConfigurations = (CFG_APP,); defaultConfigurationName = Debug; };
		CL_TST = {isa = XCConfigurationList; buildConfigurations = (CFG_TST,); defaultConfigurationName = Debug; };
		APP = {isa = PBXNativeTarget; name = Beta; productName = Beta; productType = "com.apple.product-type.application"; buildConfigurationList = CL_APP; buildPhases = (SRC_APP,); dependencies = (); };
		TST = {isa = PBXNativeTarget; name = BetaTests; productName = BetaTests; productType = "com.apple.product-type.bundle.unit-test"; buildConfigurationList = CL_TST; buildPhases = (SRC_TST,); dependencies = (); };
		PROJ = {isa = PBXProject; buildConfigurationList = CL_APP; mainGroup = GRP; targets = (APP, TST,); };
	};
	rootObject = PROJ;
}
"#,
    )
    .unwrap();

    // Auto-detect picks `Alpha.xcodeproj` -> Fallback on both build and test preflight.
    assert!(matches!(
        preflight_direct_macos_eligibility_with_developer_dir(
            &repo,
            None,
            "Alpha",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
            None,
            None,
        ),
        DirectAutoPreflight::Fallback { reason } if reason.contains("rcproject")
    ));
    assert!(matches!(
        preflight_direct_macos_test_eligibility(
            &repo,
            None,
            "",
            ApplePlatform::IosSimulator,
            &[],
            true,
            None,
        ),
        DirectAutoPreflight::Fallback { reason } if reason.contains("unit-test")
    ));

    // Explicit `project_path = Some(&beta_xp)` overrides auto-detect (and even a conflicting vcfg!)
    // for both build and test preflight.
    let conflicting_cfg = xcloom_core::config::XCLoomRepoConfig {
        project: "Alpha.xcodeproj".to_string(),
        ..Default::default()
    };
    assert_eq!(
        preflight_direct_macos_eligibility_with_developer_dir(
            &repo,
            Some(&conflicting_cfg),
            "Beta",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
            None,
            Some(&beta_xp),
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        }
    );
    assert_eq!(
        preflight_direct_macos_test_eligibility(
            &repo,
            Some(&conflicting_cfg),
            "BetaTests",
            ApplePlatform::IosSimulator,
            &[],
            true,
            Some(&beta_xp),
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        }
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn direct_macos_coredata_momc_cached_oracle() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("CoreDataAppRepo");
    let model_v1 = repo.join("App/AppModel.xcdatamodeld/AppModel.xcdatamodel");
    fs::create_dir_all(&model_v1).unwrap();
    fs::write(
        repo.join("App/App.swift"),
        r#"import Foundation
import CoreData

@main
struct CoreDataAppMain {
    static func main() {
        _ = Bundle.main.url(forResource: "AppModel", withExtension: "momd")
    }
}
"#,
    )
    .unwrap();
    fs::write(
        model_v1.join("contents"),
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<model type="com.apple.IDECoreDataModeler.DataModel" documentVersion="1.0" lastSavedToolsVersion="23605" systemVersion="24A335" minimumToolsVersion="Automatic" sourceLanguage="Swift" userDefinedModelVersionIdentifier="">
    <entity name="Note" representedClassName="Note" syncable="YES">
        <attribute name="title" optional="YES" attributeType="String"/>
    </entity>
</model>
"#,
    )
    .unwrap();
    fs::write(
        repo.join("App/AppModel.xcdatamodeld/.xccurrentversion"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>_XCCurrentVersionName</key><string>AppModel.xcdatamodel</string></dict></plist>
"#,
    )
    .unwrap();
    fs::write(
        repo.join("project.yml"),
        r#"name: CoreDataApp
targets:
  CoreDataApp:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [App]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.coredataapp
        MARKETING_VERSION: "1.0"
        CURRENT_PROJECT_VERSION: "1"
        GENERATE_INFOPLIST_FILE: YES
"#,
    )
    .unwrap();

    let cache_dir = td.path().join("cache");
    let work1 = td.path().join("work1");
    let mut opts1 = MacosDirectBuildOptions::new(&repo, &work1, &cache_dir);
    opts1.platform = ApplePlatform::IosSimulator;
    opts1.scheme_or_target = Some("CoreDataApp".into());
    let res1 = build_macos_direct(&opts1).expect("CoreData direct build must succeed");
    let momd = res1.app_path.join("AppModel.momd");
    assert!(
        momd.is_dir(),
        "missing compiled .momd in {}",
        res1.app_path.display()
    );
    assert!(
        momd.join("AppModel.mom").is_file(),
        "missing AppModel.mom inside .momd"
    );
    assert!(
        momd.join("VersionInfo.plist").is_file(),
        "missing VersionInfo.plist inside .momd"
    );

    // Second build in a fresh work_dir sharing `cache_dir` must hit CAS for `momc`!
    let work2 = td.path().join("work2");
    let mut opts2 = MacosDirectBuildOptions::new(&repo, &work2, &cache_dir);
    opts2.platform = ApplePlatform::IosSimulator;
    opts2.scheme_or_target = Some("CoreDataApp".into());
    let res2 = build_macos_direct(&opts2).expect("warm CoreData direct build must succeed");
    assert!(res2.app_path.join("AppModel.momd/AppModel.mom").is_file());
    assert_eq!(
        res2.cas_misses, 0,
        "expected full CAS hit in fresh worktree: {res2:?}"
    );
    assert!(res2.cas_hits > 0);
}

#[test]
fn standalone_spm_test_preflight_and_tuning_unit_checks() {
    let td = tempfile::tempdir().unwrap();
    let pkg_with_tests = td.path().join("PurePkg");
    fs::create_dir_all(pkg_with_tests.join("Sources/MathLib")).unwrap();
    fs::create_dir_all(pkg_with_tests.join("Tests/MathLibTests")).unwrap();
    fs::write(
        pkg_with_tests.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "PurePkg",
    products: [.library(name: "MathLib", targets: ["MathLib"])],
    targets: [
        .target(name: "MathLib"),
        .testTarget(name: "MathLibTests", dependencies: ["MathLib"]),
    ]
)
"#,
    )
    .unwrap();
    assert_eq!(
        preflight_direct_macos_test_eligibility(
            &pkg_with_tests,
            None,
            "",
            ApplePlatform::MacOs,
            &[],
            true,
            None,
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::SwiftPackage,
        }
    );

    let pkg_no_tests = td.path().join("LibOnlyPkg");
    fs::create_dir_all(pkg_no_tests.join("Sources/OnlyLib")).unwrap();
    fs::write(
        pkg_no_tests.join("Package.swift"),
            "// swift-tools-version: 6.0\nimport PackageDescription\nlet package = Package(name: \"LibOnlyPkg\", targets: [.target(name: \"OnlyLib\")])\n",
    )
    .unwrap();
    assert!(matches!(
        preflight_direct_macos_test_eligibility(
            &pkg_no_tests,
            None,
            "",
            ApplePlatform::MacOs,
            &[],
            true,
            None,
        ),
        DirectAutoPreflight::Fallback { reason } if reason.contains("testTarget")
    ));

    let mut extra = BTreeMap::new();
    extra.insert("SWIFT_OPTIMIZATION_LEVEL".into(), "-Osize".into());
    extra.insert("GCC_OPTIMIZATION_LEVEL".into(), "s".into());
    extra.insert("SWIFT_COMPILATION_MODE".into(), "singlefile".into());
    extra.insert("ENABLE_TESTABILITY".into(), "NO".into());
    let tuning = SpmBuildTuning::from_build_settings(&extra, true, "arm64_32");
    assert_eq!(tuning.arch, "arm64_32");
    assert_eq!(tuning.swift_opt_flag, "-Osize");
    assert_eq!(tuning.clang_opt_flag, "-Os");
    assert!(!tuning.testability.enabled(false));
    assert!(!tuning.use_wholemodule);

    assert_eq!(
        macos_direct_target_triple_for_arch(ApplePlatform::WatchOs, "arm64_32", "26.0"),
        "arm64_32-apple-watchos26.0"
    );
    assert_eq!(
        macos_direct_target_triple_for_arch(ApplePlatform::WatchOs, "arm64", "26.0"),
        "arm64-apple-watchos26.0"
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn direct_macos_ibtool_storyboard_and_xib_cached_oracle() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("StoryboardAppRepo");
    fs::create_dir_all(repo.join("App/Base.lproj")).unwrap();
    fs::write(
        repo.join("App/App.swift"),
        r#"import UIKit

@main
class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("App/Base.lproj/Main.storyboard"),
        r#"<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<document type="com.apple.InterfaceBuilder3.CocoaTouch.Storyboard.XIB" version="3.0" toolsVersion="21507" targetRuntime="iOS.CocoaTouch" propertyAccessControl="none" useAutolayout="YES" useTraitCollections="YES" useSafeAreas="YES" colorMatched="YES" initialViewController="BYZ-38-t0r">
    <device id="retina6_12" orientation="portrait" appearance="light"/>
    <scenes>
        <scene sceneID="tne-QT-ifu">
            <objects>
                <viewController id="BYZ-38-t0r" sceneMemberID="viewController">
                    <view key="view" contentMode="scaleToFill" id="8bC-Xf-vdC">
                        <rect key="frame" x="0.0" y="0.0" width="393" height="852"/>
                        <autoresizingMask key="autoresizingMask" widthSizable="YES" heightSizable="YES"/>
                        <color key="backgroundColor" systemColor="systemBackgroundColor"/>
                    </view>
                </viewController>
                <placeholder placeholderIdentifier="IBFirstResponder" id="dkx-z0-nzr" sceneMemberID="firstResponder"/>
            </objects>
        </scene>
    </scenes>
</document>
"#,
    )
    .unwrap();
    fs::write(
        repo.join("App/Base.lproj/LaunchScreen.storyboard"),
        r#"<?xml version="1.0" encoding="UTF-8" standalone="no"?>
<document type="com.apple.InterfaceBuilder3.CocoaTouch.Storyboard.XIB" version="3.0" toolsVersion="21507" targetRuntime="iOS.CocoaTouch" propertyAccessControl="none" useAutolayout="YES" launchScreen="YES" useTraitCollections="YES" useSafeAreas="YES" colorMatched="YES" initialViewController="01J-lp-oVM">
    <device id="retina6_12" orientation="portrait" appearance="light"/>
    <scenes>
        <scene sceneID="EHf-IW-A2E">
            <objects>
                <viewController id="01J-lp-oVM" sceneMemberID="viewController">
                    <view key="view" contentMode="scaleToFill" id="Ze5-6b-2t3">
                        <rect key="frame" x="0.0" y="0.0" width="393" height="852"/>
                        <autoresizingMask key="autoresizingMask" widthSizable="YES" heightSizable="YES"/>
                        <color key="backgroundColor" systemColor="systemBackgroundColor"/>
                    </view>
                </viewController>
                <placeholder placeholderIdentifier="IBFirstResponder" id="iYj-Kq-Ea1" userLabel="First Responder" sceneMemberID="firstResponder"/>
            </objects>
        </scene>
    </scenes>
</document>
"#,
    )
    .unwrap();
    fs::write(
        repo.join("App/CardView.xib"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<document type="com.apple.InterfaceBuilder3.CocoaTouch.XIB" version="3.0" toolsVersion="21507" targetRuntime="iOS.CocoaTouch" propertyAccessControl="none" useAutolayout="YES" useTraitCollections="YES" useSafeAreas="YES" colorMatched="YES">
    <device id="retina6_12" orientation="portrait" appearance="light"/>
    <objects>
        <placeholder placeholderIdentifier="IBFilesOwner" id="-1" userLabel="File's Owner"/>
        <placeholder placeholderIdentifier="IBFirstResponder" id="-2" customClass="UIResponder"/>
        <view contentMode="scaleToFill" id="iN0-l3-epB">
            <rect key="frame" x="0.0" y="0.0" width="320" height="120"/>
            <autoresizingMask key="autoresizingMask" widthSizable="YES" heightSizable="YES"/>
            <color key="backgroundColor" systemColor="systemBackgroundColor"/>
        </view>
    </objects>
</document>
"#,
    )
    .unwrap();
    fs::write(
        repo.join("project.yml"),
        r#"name: StoryboardApp
targets:
  StoryboardApp:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [App]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.storyboardapp
        MARKETING_VERSION: "1.0"
        CURRENT_PROJECT_VERSION: "1"
        GENERATE_INFOPLIST_FILE: YES
        INFOPLIST_KEY_UILaunchStoryboardName: LaunchScreen
        INFOPLIST_KEY_UIMainStoryboardFile: Main
"#,
    )
    .unwrap();

    assert_eq!(
        preflight_direct_macos_eligibility(
            &repo,
            None,
            "StoryboardApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeGen,
        }
    );

    let cache_dir = td.path().join("cache");
    let work1 = td.path().join("work1");
    let mut opts1 = MacosDirectBuildOptions::new(&repo, &work1, &cache_dir);
    opts1.platform = ApplePlatform::IosSimulator;
    opts1.scheme_or_target = Some("StoryboardApp".into());
    let res1 = build_macos_direct(&opts1).expect("storyboard+xib direct build must succeed");

    assert!(
        res1.app_path
            .join("Base.lproj/Main.storyboardc/Info.plist")
            .is_file(),
        "missing compiled+linked Base.lproj/Main.storyboardc in {}",
        res1.app_path.display()
    );
    assert!(
        res1.app_path
            .join("Base.lproj/LaunchScreen.storyboardc/Info.plist")
            .is_file(),
        "missing compiled+linked Base.lproj/LaunchScreen.storyboardc"
    );
    assert!(
        res1.app_path.join("CardView.nib").is_file(),
        "missing compiled CardView.nib"
    );
    let cs = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(&res1.app_path)
        .output()
        .unwrap();
    assert!(
        cs.status.success(),
        "codesign --verify failed: {}",
        String::from_utf8_lossy(&cs.stderr)
    );

    // Second build in a fresh work_dir sharing `cache_dir` must hit CAS with 0 misses!
    let work2 = td.path().join("work2");
    let mut opts2 = MacosDirectBuildOptions::new(&repo, &work2, &cache_dir);
    opts2.platform = ApplePlatform::IosSimulator;
    opts2.scheme_or_target = Some("StoryboardApp".into());
    let res2 = build_macos_direct(&opts2).expect("warm storyboard+xib direct build must succeed");
    assert!(res2
        .app_path
        .join("Base.lproj/Main.storyboardc/Info.plist")
        .is_file());
    assert!(res2
        .app_path
        .join("Base.lproj/LaunchScreen.storyboardc/Info.plist")
        .is_file());
    assert!(res2.app_path.join("CardView.nib").is_file());
    assert_eq!(
        res2.cas_misses, 0,
        "expected full CAS hit in fresh worktree: {res2:?}"
    );
    assert!(res2.cas_hits > 0);
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn direct_macos_standalone_spm_xctest_and_swift_testing_oracle() {
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("CalcKit");
    fs::create_dir_all(pkg.join("Sources/CalcKit/Resources")).unwrap();
    fs::create_dir_all(pkg.join("Tests/CalcKitTests")).unwrap();
    fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "CalcKit",
    platforms: [.macOS(.v15), .iOS(.v18)],
    products: [.library(name: "CalcKit", targets: ["CalcKit"])],
    targets: [
        .target(
            name: "CalcKit",
            resources: [.copy("Resources/greeting.txt")]
        ),
        .testTarget(
            name: "CalcKitTests",
            dependencies: ["CalcKit"]
        ),
    ]
)
"#,
    )
    .unwrap();
    fs::write(
        pkg.join("Sources/CalcKit/Resources/greeting.txt"),
        "hello-spm-direct\n",
    )
    .unwrap();
    fs::write(
        pkg.join("Sources/CalcKit/Calc.swift"),
        r#"import Foundation

public enum Calc {
    public static func add(_ a: Int, _ b: Int) -> Int { a + b }
    internal static func secretFactor() -> Int { 7 }
    public static func greeting() -> String {
        guard let url = Bundle.module.url(forResource: "greeting", withExtension: "txt"),
              let txt = try? String(contentsOf: url, encoding: .utf8) else {
            return ""
        }
        return txt.trimmingCharacters(in: .whitespacesAndNewlines)
    }
}
"#,
    )
    .unwrap();
    fs::write(
        pkg.join("Tests/CalcKitTests/CalcTests.swift"),
        r#"import XCTest
import Testing
@testable import CalcKit

final class CalcXCTests: XCTestCase {
    func testAddAndTestableInternal() {
        XCTAssertEqual(Calc.add(2, 3), 5)
        XCTAssertEqual(Calc.secretFactor(), 7)
        XCTAssertEqual(Calc.greeting(), "hello-spm-direct")
    }
}

@Test func swiftTestingAddCheck() {
    #expect(Calc.add(10, 32) == 42)
}
"#,
    )
    .unwrap();

    let cache_dir = td.path().join("cache");
    let work_dir = td.path().join("work");
    let mut opts = MacosDirectTestBuildOptions::new(&pkg, &work_dir, &cache_dir);
    opts.platform = ApplePlatform::MacOs;

    // Cold build + execute (XCTestCase + Swift Testing @Test + @testable + Bundle.module!)
    let cold = crate::direct_test_run::run_direct_test_suite(
        &opts,
        &crate::direct_test_run::DirectTestRunOptions::default(),
    )
    .expect("cold standalone Package.swift direct xctest must succeed");
    assert!(
        cold.ok,
        "expected passing standalone SPM tests:\n{}",
        cold.output
    );
    assert!(
        cold.passed >= 2,
        "expected >= 2 passed tests (XCTest + @Test), got {}: {}",
        cold.passed,
        cold.output
    );
    assert_eq!(cold.failed, 0);
    assert_eq!(cold.project_kind, LinuxProjectKind::SwiftPackage);

    // Warm re-run: load-independent proof of 0 CAS misses (0 compiler/linker invocations)
    let warm = crate::direct_test_run::run_direct_test_suite(
        &opts,
        &crate::direct_test_run::DirectTestRunOptions::default(),
    )
    .expect("warm standalone Package.swift direct xctest must succeed");
    assert!(warm.ok, "warm run failed:\n{}", warm.output);
    assert_eq!(
        warm.cas_misses, 0,
        "expected 0 CAS misses on warm run: {warm:?}"
    );
    assert!(warm.cas_hits > 0, "expected CAS hits on warm run: {warm:?}");
    assert!(warm.passed >= 2);

    // Introduce a failing assertion and verify structured failure reporting!
    fs::write(
        pkg.join("Tests/CalcKitTests/CalcTests.swift"),
        r#"import XCTest
@testable import CalcKit

final class CalcXCTests: XCTestCase {
    func testIntentionalFailure() {
        XCTAssertEqual(Calc.add(2, 2), 99)
    }
}
"#,
    )
    .unwrap();
    let failed = crate::direct_test_run::run_direct_test_suite(
        &opts,
        &crate::direct_test_run::DirectTestRunOptions::default(),
    )
    .expect("failing test run should return structured result");
    assert!(!failed.ok, "expected failing test run to report ok=false");
    assert!(
        failed.failed >= 1,
        "expected failed >= 1: {}",
        failed.output
    );
}

#[test]
fn pbxproj_level5_overrides_entitlements_and_appex_info_plist_parity() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    fs::create_dir_all(root.join("App.xcodeproj")).unwrap();
    fs::create_dir_all(root.join("Watch")).unwrap();
    fs::create_dir_all(root.join("Ext")).unwrap();
    fs::write(
        root.join("Watch/Default.entitlements"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>com.apple.security.application-groups</key><array><string>group.default</string></array></dict></plist>"#,
    )
    .unwrap();
    fs::write(
        root.join("Watch/Device.entitlements"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>com.apple.developer.healthkit</key><true/></dict></plist>"#,
    )
    .unwrap();
    fs::write(
        root.join("Ext/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>NSExtension</key><dict><key>NSExtensionPointIdentifier</key><string>com.apple.widgetkit-extension</string></dict>
  <key>KeychainGroup</key><string>$(AppIdentifierPrefix)com.example.app</string>
</dict></plist>"#,
    )
    .unwrap();

    let pbx = r#"// !$*UTF8*$!
{
    archiveVersion = 1;
    classes = {};
    objectVersion = 56;
    objects = {
        P0 = { isa = PBXProject; buildConfigurationList = CL0; mainGroup = G0; targets = (T_W, T_E); };
        G0 = { isa = PBXGroup; children = (); sourceTree = "<group>"; };
        CL0 = { isa = XCConfigurationList; buildConfigurations = (C0); defaultConfigurationName = Debug; };
        C0 = { isa = XCBuildConfiguration; name = Debug; buildSettings = {}; };
        T_W = { isa = PBXNativeTarget; name = WatchApp; productName = WatchApp; productType = "com.apple.product-type.application"; buildConfigurationList = CL_W; buildPhases = (); dependencies = (); };
        CL_W = { isa = XCConfigurationList; buildConfigurations = (C_W); defaultConfigurationName = Debug; };
        C_W = { isa = XCBuildConfiguration; name = Debug; buildSettings = {
            SDKROOT = watchos;
            PRODUCT_BUNDLE_IDENTIFIER = com.example.app.watchkitapp;
            CODE_SIGN_ENTITLEMENTS = "$(CUSTOM_WATCH_ENT)";
            CUSTOM_WATCH_ENT = Watch/Default.entitlements;
        }; };
        T_E = { isa = PBXNativeTarget; name = WidgetExt; productName = WidgetExt; productType = "com.apple.product-type.app-extension"; buildConfigurationList = CL_E; buildPhases = (); dependencies = (); };
        CL_E = { isa = XCConfigurationList; buildConfigurations = (C_E); defaultConfigurationName = Debug; };
        C_E = { isa = XCBuildConfiguration; name = Debug; buildSettings = {
            SDKROOT = iphoneos;
            PRODUCT_BUNDLE_IDENTIFIER = com.example.app.widgets;
            INFOPLIST_FILE = Ext/Info.plist;
            CODE_SIGN_ENTITLEMENTS = "$(CUSTOM_EXT_ENT)";
            CUSTOM_EXT_ENT = Watch/Default.entitlements;
        }; };
    };
    rootObject = P0;
}
"#;
    let pbx_path = root.join("App.xcodeproj/project.pbxproj");
    fs::write(&pbx_path, pbx).unwrap();

    let mut overrides = BTreeMap::new();
    overrides.insert(
        "CUSTOM_WATCH_ENT".into(),
        "Watch/Device.entitlements".into(),
    );
    overrides.insert("CUSTOM_EXT_ENT".into(), String::new());
    overrides.insert("DEVELOPMENT_TEAM".into(), "TEAM123456".into());
    overrides.insert("BUILD_MACHINE_OS_BUILD".into(), "25G83".into());

    let proj = PbxProject::parse_xcodeproj_for_platform_with_overrides(
        &pbx_path,
        "Debug",
        ApplePlatform::Ios,
        Some("27.1"),
        &overrides,
    )
    .unwrap();

    let w = proj.targets.iter().find(|t| t.name == "WatchApp").unwrap();
    assert_eq!(
        w.code_sign_entitlements.as_deref(),
        Some(root.join("Watch/Device.entitlements").as_path()),
        "Level-5 override must redirect $(CUSTOM_WATCH_ENT) before evaluation"
    );
    let e = proj.targets.iter().find(|t| t.name == "WidgetExt").unwrap();
    assert_eq!(
        e.code_sign_entitlements, None,
        "empty Level-5 override must clear $(CUSTOM_EXT_ENT) entitlements"
    );

    let ios_manifest: SdkManifest = serde_json::from_value(serde_json::json!({
        "platform": "iphoneos",
            "canonical_name": "iphoneos27.1",
            "sdk_version": "27.1",
            "default_deployment_target": "17.0",
            "build_version_platform_id": 2
    }))
    .unwrap();
    let ext_plist = build_resolved_appex_info_plist_with_manifest(
        e,
        "com.example.app.widgets",
        "1.0",
        "42",
        "17.0",
        "27.1",
        Some(&ios_manifest),
    )
    .unwrap();
    assert_eq!(
        ext_plist.get("KeychainGroup").and_then(|v| v.as_string()),
        Some("TEAM123456.com.example.app"),
        "$(AppIdentifierPrefix) must expand using DEVELOPMENT_TEAM"
    );
    assert_eq!(
        ext_plist
            .get("BuildMachineOSBuild")
            .and_then(|v| v.as_string()),
        Some("25G83")
    );
    assert!(
        !ext_plist.contains_key("LSRequiresIPhoneOS"),
        ".appex Info.plist must omit LSRequiresIPhoneOS"
    );
    assert!(
        ext_plist.contains_key("UIRequiredDeviceCapabilities"),
        "iphoneos .appex Info.plist must populate UIRequiredDeviceCapabilities"
    );
}

#[test]
fn stat_hash_cache_rehashes_same_size_file_within_two_second_mtime_window() {
    let td = tempfile::tempdir().unwrap();
    let cache = crate::spm_graph::StatHashCache::load(td.path());
    let f = td.path().join("FastEdit.swift");
    fs::write(&f, b"let val = 1001\n").unwrap();
    let orig_meta = fs::metadata(&f).unwrap();
    let orig_mtime = orig_meta.modified().unwrap();
    let (len1, h1) = cache.hash_file(&f).unwrap();

    // Overwrite in place with exact same byte length AND force identical mtime within 2s of now:
    fs::write(&f, b"let val = 2002\n").unwrap();
    let fh = fs::OpenOptions::new().write(true).open(&f).unwrap();
    fh.set_modified(orig_mtime).unwrap();
    drop(fh);

    // 1. Fresh (<2s) entries are NOT persisted across sessions, and even a disk-loaded entry
    //    whose mtime is within 2 seconds of now MUST keep the 2-second guard and re-read disk.
    cache.save_if_dirty();
    let cache_after_save = crate::spm_graph::StatHashCache::load(td.path());
    let (len_saved, h_saved) = cache_after_save.hash_file(&f).unwrap();
    assert_eq!(len1, len_saved);
    assert_ne!(
        h1, h_saved,
        "fresh (<2s) entry must not be persisted and must be re-hashed on next load"
    );

    // Explicitly write a V4 stat-hash-v1.bin record carrying `orig_mtime` (within 2s of now)
    // and stale `h1` to prove disk-loaded entries enforce the 2-second mtime window guard.
    #[cfg(unix)]
    {
        let pstr = f.to_str().unwrap().as_bytes();
        let mut raw = Vec::new();
        raw.extend_from_slice(b"XLSH0004");
        raw.push(1u8);
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&(pstr.len() as u32).to_le_bytes());
        raw.extend_from_slice(pstr);
        raw.extend_from_slice(&crate::local_stamp::LocalStamp::file(&f).unwrap().bytes());
        raw.extend_from_slice(&h1);
        raw.push(0u8);
        fs::write(td.path().join("stat-hash-v1.bin"), &raw).unwrap();
        let disk_cache = crate::spm_graph::StatHashCache::load(td.path());
        assert_eq!(disk_cache.entry_count(), 1);
        let (len_disk, h_disk) = disk_cache.hash_file(&f).unwrap();
        assert_eq!(len1, len_disk);
        assert_ne!(
            h1, h_disk,
            "disk-loaded StatHashCache entries must re-read files whose mtime is within 2 seconds of now"
        );
    }

    // 2. After `clear_build_memos()` (e.g. post Run Script), in-session entries are demoted back
    //    to the 2-second mtime safety guard and re-read from disk immediately.
    cache.clear_build_memos();
    let (len2, h2) = cache.hash_file(&f).unwrap();
    assert_eq!(len1, len2);
    assert_ne!(
        h1, h2,
        "demoted StatHashCache entries must re-read files whose mtime is within 2 seconds of now"
    );
}

#[test]
fn appintents_scanner_and_stored_property_layout_extractor_soundness() {
    assert!(!swift_source_uses_appintents(
        b"// import AppIntents\nlet s = \"import AppIntents : AppIntent\"\nstruct Plain {}\n"
    ));
    assert!(swift_source_uses_appintents(
        b"import Foundation\nimport AppIntents\nstruct NoteIntent: AppIntent {}\n"
    ));
    assert!(swift_source_uses_appintents(
        b"@preconcurrency import AppIntents\n"
    ));

    let v1 = r#"
import SwiftUI
struct OrderCard: View {
    let orderId: String
    @State private var count: Int = 0
    static let version = 1
    var body: some View {
        Text("\(orderId): \(count)")
    }
}
"#;
    let v2_body_only = r#"
import SwiftUI
struct OrderCard: View {
    let orderId: String
    @State private var count: Int = 99
    static let version = 2
    var doubled: Int { count * 2 }
    var body: some View {
        Text("Updated \(orderId): \(doubled)")
    }
}
"#;
    let v3_added_stored = r#"
import SwiftUI
struct OrderCard: View {
    let orderId: String
    @State private var count: Int = 0
    var extraStored: Bool = false
    var body: some View { Text(orderId) }
}
"#;
    let p1 = xcloom_core::swift_syntax::extract_swift_branch_safety_surface(v1)
        .unwrap()
        .type_layout_skeletons;
    let p2 = xcloom_core::swift_syntax::extract_swift_branch_safety_surface(v2_body_only)
        .unwrap()
        .type_layout_skeletons;
    let p3 = xcloom_core::swift_syntax::extract_swift_branch_safety_surface(v3_added_stored)
        .unwrap()
        .type_layout_skeletons;
    assert_eq!(
        p1, p2,
        "body/computed/static/default-value edits must keep stored layout equal"
    );
    assert_ne!(
        p1, p3,
        "adding a stored property must trigger layout mismatch"
    );
}

#[test]
fn pbxproj_and_xcodegen_script_stages_order_relative_to_sources_and_frameworks() {
    let td = tempfile::tempdir().unwrap();
    let yg_dir = td.path().join("YgScripts");
    fs::create_dir_all(yg_dir.join("Sources")).unwrap();
    fs::write(
        yg_dir.join("Sources/Main.swift"),
        "@main struct App { static func main() {} }\n",
    )
    .unwrap();
    fs::write(
        yg_dir.join("project.yml"),
        r#"name: ScriptedApp
targets:
  ScriptedApp:
    type: application
    platform: iOS
    deploymentTarget: "18.0"
    sources:
      - Sources
      - Sources/PreGen.swift
    preBuildScripts:
      - name: Codegen
        script: "echo '// gen' > \"$SRCROOT/Sources/PreGen.swift\""
        outputFiles:
          - $(SRCROOT)/Sources/PreGen.swift
    postCompileScripts:
      - name: LintAfterCompile
        script: "true"
        basedOnDependencyAnalysis: false
    postBuildScripts:
      - name: StampBundle
        script: "true"
        runOnlyForDeploymentPostprocessing: true
    settings:
      PRODUCT_BUNDLE_IDENTIFIER: com.example.scripted
"#,
    )
    .unwrap();

    let proj =
        crate::xcodegen::parse_xcodegen_file(&yg_dir.join("project.yml"), "Debug", Some("18.0"))
            .expect(
                "parse project.yml with pre/post scripts and pre-declared generated Swift file",
            );
    let t = &proj.targets[0];
    assert_eq!(t.shell_script_phases.len(), 3);
    assert_eq!(
        t.shell_script_phases[0].stage,
        crate::pbxproj_build::PbxScriptStage::PreCompile
    );
    assert!(t.shell_script_phases[0].based_on_dependency_analysis);
    assert_eq!(
        t.shell_script_phases[1].stage,
        crate::pbxproj_build::PbxScriptStage::PostCompile
    );
    assert!(!t.shell_script_phases[1].based_on_dependency_analysis);
    assert_eq!(
        t.shell_script_phases[2].stage,
        crate::pbxproj_build::PbxScriptStage::PostLink
    );
    assert!(t.shell_script_phases[2].run_only_for_deployment_postprocessing);
    assert!(
        t.sources
            .iter()
            .any(|s| s.path.ends_with("Sources/PreGen.swift")),
        "pre-script declared Swift output in sources must be accepted before script runs"
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn direct_macos_appintents_and_precompile_script_phase_oracle() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("IntentsScriptApp");
    let cache_dir = td.path().join("cache");
    let work_dir = td.path().join("work");
    fs::create_dir_all(repo.join("App")).unwrap();
    fs::create_dir_all(repo.join("Ext")).unwrap();
    fs::create_dir_all(repo.join("Config")).unwrap();

    fs::write(repo.join("Config/stamp.txt"), "sample-intents-v1\n").unwrap();
    fs::write(
        repo.join("App/OpenQuickNoteIntent.swift"),
        r#"import Foundation
import AppIntents

struct OpenQuickNoteIntent: AppIntent {
    static let title: LocalizedStringResource = "Open Quick Note"
    static let description = IntentDescription("Opens a quick note in the app.")

    func perform() async throws -> some IntentResult & ReturnsValue<String> {
        .result(value: GeneratedBuildInfo.stamp)
    }
}

struct QuickNoteShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: OpenQuickNoteIntent(),
            phrases: ["Open quick note in \(.applicationName)"],
            shortTitle: "Quick Note",
            systemImageName: "note.text"
        )
    }
}

@main
struct IntentsScriptAppMain {
    static func main() {
        _ = GeneratedBuildInfo.stamp
    }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("Ext/WidgetExt.swift"),
        r#"import Foundation

@main
struct WidgetExtEntry {
    static func main() {
        _ = ExtGeneratedInfo.tag
    }
}
"#,
    )
    .unwrap();

    let pre_counter = td.path().join("pre_runs.log");
    let post_uncached_counter = td.path().join("post_uncached_runs.log");
    fs::write(
        repo.join("project.yml"),
        format!(
            r#"name: IntentsScriptApp
targets:
  NoteExt:
    type: app-extension
    platform: iOS
    deploymentTarget: "18.0"
    sources:
      - Ext
    preBuildScripts:
      - name: GenerateExtInfo
        script: |
          printf 'enum ExtGeneratedInfo {{ static let tag = "ext-ok" }}\n' > "$SCRIPT_OUTPUT_FILE_0"
        outputFiles:
          - $(DERIVED_FILE_DIR)/ExtGeneratedInfo.swift
    info:
      path: Ext/Info.plist
      properties:
        NSExtension:
          NSExtensionPointIdentifier: com.apple.widgetkit-extension
    settings:
      PRODUCT_BUNDLE_IDENTIFIER: com.example.intentsapp.ext
  IntentsScriptApp:
    type: application
    platform: iOS
    deploymentTarget: "18.0"
    sources:
      - App
    dependencies:
      - target: NoteExt
    preBuildScripts:
      - name: GenerateBuildInfo
        script: |
          test "$SCRIPT_INPUT_FILE_COUNT" = "1"
          test "$SCRIPT_OUTPUT_FILE_COUNT" = "1"
          test -n "$DERIVED_FILE_DIR"
          val="$(tr -d '\r\n' < "$SCRIPT_INPUT_FILE_0")"
          echo run >> "{pre_log}"
          printf 'public enum GeneratedBuildInfo {{\n    public static let stamp = "codegen-%s"\n}}\n' "$val" > "$SCRIPT_OUTPUT_FILE_0"
        inputFiles:
          - $(SRCROOT)/Config/stamp.txt
        outputFiles:
          - $(DERIVED_FILE_DIR)/GeneratedBuildInfo.swift
    postBuildScripts:
      - name: AlwaysRunPostStamp
        script: |
          test "$EXECUTABLE_PATH" = "IntentsScriptApp.app/IntentsScriptApp"
          echo run >> "{post_log}"
    settings:
      PRODUCT_BUNDLE_IDENTIFIER: com.example.intentsapp
"#,
            pre_log = pre_counter.display(),
            post_log = post_uncached_counter.display(),
        ),
    )
    .unwrap();
    fs::write(
        repo.join("Ext/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict></dict></plist>"#,
    )
    .unwrap();

    let mut opts = MacosDirectBuildOptions::new(&repo, &work_dir, &cache_dir);
    opts.platform = ApplePlatform::IosSimulator;
    opts.allow_run_scripts = true;

    let res1 = build_macos_direct(&opts).expect(
        "cold direct build with preBuildScripts + AppIntents must succeed without xcodebuild",
    );
    assert_eq!(res1.engine, "direct");

    // 1. Verify GeneratedBuildInfo.swift compiled into the linked Mach-O binary
    let app_bin_bytes = fs::read(res1.app_path.join("IntentsScriptApp")).unwrap();
    assert!(
        app_bin_bytes
            .windows(b"codegen-sample-intents-v1".len())
            .any(|w| w == b"codegen-sample-intents-v1"),
        "pre-compile generated Swift constant must be linked into app executable"
    );
    assert!(
        !cache_dir.join("swift-inc").exists(),
        "incremental Swift outputs must stay in local swift-inc-local, never syncable swift-inc"
    );

    // 2. Verify Metadata.appintents/extract.actionsdata exists and parses as valid JSON containing OpenQuickNoteIntent
    let actions_path = res1
        .app_path
        .join("Metadata.appintents/extract.actionsdata");
    assert!(
        actions_path.is_file(),
        "Metadata.appintents/extract.actionsdata must exist at {}",
        actions_path.display()
    );
    let actions_raw = fs::read_to_string(&actions_path).unwrap();
    let actions_json: serde_json::Value =
        serde_json::from_str(&actions_raw).expect("extract.actionsdata must parse as valid JSON");
    assert!(
        actions_json.is_object(),
        "extract.actionsdata root must be a JSON object"
    );
    assert!(
        actions_raw.contains("OpenQuickNoteIntent"),
        "extract.actionsdata must contain OpenQuickNoteIntent identifier, got: {}",
        &actions_raw[..actions_raw.len().min(600)]
    );

    // 3. Verify codesign --verify --deep --strict passes on host app + nested .appex + Metadata.appintents
    let cs_out = std::process::Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(&res1.app_path)
        .output()
        .unwrap();
    assert!(
        cs_out.status.success(),
        "codesign --verify --deep --strict failed: {}",
        String::from_utf8_lossy(&cs_out.stderr)
    );

    // 4. Warm rebuild: preBuildScript with declared input+output is cached (still 1 run),
    // while postBuildScript with empty outputFiles re-runs on every build (2 runs)!
    let res2 = build_macos_direct(&opts).expect("warm direct rebuild must succeed");
    let pre_runs = fs::read_to_string(&pre_counter).unwrap().lines().count();
    let post_runs = fs::read_to_string(&post_uncached_counter)
        .unwrap()
        .lines()
        .count();
    assert_eq!(
        pre_runs, 1,
        "script phase with declared inputFiles + outputFiles must hit cache on warm build"
    );
    assert_eq!(
        post_runs, 2,
        "script phase with empty outputFiles must re-run on every build"
    );
    assert!(res2
        .app_path
        .join("Metadata.appintents/extract.actionsdata")
        .is_file());
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn direct_macos_multifile_hot_patch_dlopen_oracle() {
    use std::ffi::CString;

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("MultiHotApp");
    let cache_dir = td.path().join("cache");
    let work_dir = td.path().join("work");
    fs::create_dir_all(repo.join("Sources")).unwrap();

    // File A (`Caller.swift`) + File B (`Helper.swift`)
    fs::write(
        repo.join("Sources/Caller.swift"),
        r#"import Foundation

public struct GreetingModel {
    public let prefixText: String
    public init(prefixText: String) { self.prefixText = prefixText }
}

public func computeCombinedScore() -> Int32 {
    baseHelperValue()
}

@main
struct MultiHotAppMain {
    static func main() {
        _ = computeCombinedScore()
    }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("Sources/Helper.swift"),
        r#"import Foundation

func baseHelperValue() -> Int32 {
    10
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("project.yml"),
        r#"name: MultiHotApp
targets:
  MultiHotApp:
    type: application
    platform: macOS
    deploymentTarget: "15.0"
    sources:
      - Sources
    settings:
      PRODUCT_BUNDLE_IDENTIFIER: com.example.multihot
"#,
    )
    .unwrap();

    let mut opts = MacosDirectBuildOptions::new(&repo, &work_dir, &cache_dir);
    opts.platform = ApplePlatform::MacOs;
    let initial = build_macos_direct(&opts).expect("initial direct macOS Debug build");
    assert_eq!(initial.engine, "direct");
    assert!(work_dir.join("hot-index.json").is_file());

    // Generation 1: Edit BOTH files simultaneously!
    // File B adds a brand-new internal helper `addedInGen1Helper()`, and File A calls it
    // and exposes `@_cdecl("xcloom_multihot_gen1_eval")` for in-process dlopen verification.
    fs::write(
        repo.join("Sources/Helper.swift"),
        r#"import Foundation

func baseHelperValue() -> Int32 {
    10
}

func addedInGen1Helper() -> Int32 {
    101
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("Sources/Caller.swift"),
        r#"import Foundation

public struct GreetingModel {
    public let prefixText: String
    public init(prefixText: String) { self.prefixText = prefixText }
}

public func computeCombinedScore() -> Int32 {
    addedInGen1Helper() + 5
}

@_cdecl("xcloom_multihot_probe")
public func xcloomMultihotProbe() -> Int32 {
    computeCombinedScore()
}

@main
struct MultiHotAppMain {
    static func main() {
        _ = computeCombinedScore()
    }
}
"#,
    )
    .unwrap();

    // Run `build_direct_hot_dylib` WITHOUT `--file` (`file_path: PathBuf::new()`)!
    let gen1 = build_direct_hot_dylib(&DirectHotPatchOptions {
        run: Default::default(),
        work_dir: work_dir.clone(),
        file_path: PathBuf::new(),
        scheme_or_target: None,
        platform: None,
        out_dylib: None,
        developer_dir: None,
        team_id: String::new(),
        signing_material: SigningMaterial::AdHoc,
    })
    .expect("gen1 multi-file hot patch without --file must succeed");
    assert!(!gen1.requires_full_rebuild);
    assert_eq!(
        gen1.compiled_files.len(),
        2,
        "both dirty Swift files must compile together"
    );
    assert_eq!(
        gen1.dylib_path.file_name().and_then(|s| s.to_str()),
        Some(format!("patch-{}.dylib", gen1.patch_sha12).as_str())
    );
    assert_eq!(
        gen1.install_name,
        format!("@rpath/patch-{}.dylib", gen1.patch_sha12)
    );

    // Generation 2: Edit both files AGAIN with a second new helper in File B (`addedInGen2Helper`)!
    fs::write(
        repo.join("Sources/Helper.swift"),
        r#"import Foundation

func baseHelperValue() -> Int32 {
    10
}

func addedInGen2Helper() -> Int32 {
    202
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("Sources/Caller.swift"),
        r#"import Foundation

public struct GreetingModel {
    public let prefixText: String
    public init(prefixText: String) { self.prefixText = prefixText }
}

public func computeCombinedScore() -> Int32 {
    addedInGen2Helper() + 8
}

@_cdecl("xcloom_multihot_probe")
public func xcloomMultihotProbe() -> Int32 {
    computeCombinedScore()
}

@main
struct MultiHotAppMain {
    static func main() {
        _ = computeCombinedScore()
    }
}
"#,
    )
    .unwrap();

    let gen2 = build_direct_hot_dylib(&DirectHotPatchOptions {
        run: Default::default(),
        work_dir: work_dir.clone(),
        file_path: PathBuf::new(),
        scheme_or_target: None,
        platform: None,
        out_dylib: None,
        developer_dir: None,
        team_id: String::new(),
        signing_material: SigningMaterial::AdHoc,
    })
    .expect("gen2 multi-file hot patch without --file must succeed");
    assert!(!gen2.requires_full_rebuild);
    assert_ne!(gen1.patch_sha12, gen2.patch_sha12);
    assert_ne!(gen1.dylib_path, gen2.dylib_path);

    // Load BOTH successive generations in-process via `dlopen(..., RTLD_NOW | RTLD_LOCAL)` and
    // verify `dlsym` executes each generation's cross-file Swift call without stale caching!
    const RTLD_NOW: i32 = 0x2;
    const RTLD_LOCAL: i32 = 0x4;
    unsafe extern "C" {
        fn dlopen(filename: *const std::os::raw::c_char, flags: i32) -> *mut std::ffi::c_void;
        fn dlsym(
            handle: *mut std::ffi::c_void,
            symbol: *const std::os::raw::c_char,
        ) -> *mut std::ffi::c_void;
        fn dlclose(handle: *mut std::ffi::c_void) -> i32;
    }
    unsafe {
        let p1 = CString::new(gen1.dylib_path.to_str().unwrap()).unwrap();
        let h1 = dlopen(p1.as_ptr(), RTLD_NOW | RTLD_LOCAL);
        assert!(!h1.is_null(), "dlopen gen1 failed");
        let sym_name = CString::new("xcloom_multihot_probe").unwrap();
        let f1_ptr = dlsym(h1, sym_name.as_ptr());
        assert!(!f1_ptr.is_null(), "dlsym gen1 failed");
        let f1: extern "C" fn() -> i32 = std::mem::transmute(f1_ptr);
        assert_eq!(
            f1(),
            106,
            "gen1 must evaluate 101 + 5 across Caller.swift -> Helper.swift"
        );

        let p2 = CString::new(gen2.dylib_path.to_str().unwrap()).unwrap();
        let h2 = dlopen(p2.as_ptr(), RTLD_NOW | RTLD_LOCAL);
        assert!(!h2.is_null(), "dlopen gen2 failed");
        assert_ne!(
            h1, h2,
            "content-hashed install_name must prevent dyld stale handle reuse"
        );
        let f2_ptr = dlsym(h2, sym_name.as_ptr());
        assert!(!f2_ptr.is_null(), "dlsym gen2 failed");
        let f2: extern "C" fn() -> i32 = std::mem::transmute(f2_ptr);
        assert_eq!(
            f2(),
            210,
            "gen2 must evaluate 202 + 8 across Caller.swift -> Helper.swift"
        );

        dlclose(h2);
        dlclose(h1);
    }

    // Generation 3: Mutate stored property on `GreetingModel` -> must return `requires_full_rebuild: true`!
    fs::write(
        repo.join("Sources/Caller.swift"),
        r#"import Foundation

public struct GreetingModel {
    public let prefixText: String
    public let addedStoredCounter: Int
}

@main
struct MultiHotAppMain {
    static func main() {}
}
"#,
    )
    .unwrap();
    let gen3 = build_direct_hot_dylib(&DirectHotPatchOptions {
        run: Default::default(),
        work_dir: work_dir.clone(),
        file_path: PathBuf::new(),
        scheme_or_target: None,
        platform: None,
        out_dylib: None,
        developer_dir: None,
        team_id: String::new(),
        signing_material: SigningMaterial::AdHoc,
    })
    .expect("stored-property mutation must return structured DirectHotPatchResult");
    assert!(
        gen3.requires_full_rebuild,
        "stored-property layout mutation must report requires_full_rebuild=true: {gen3:?}"
    );
    let gen3_reason = gen3.rebuild_reason.as_deref().unwrap_or("");
    assert!(
        gen3_reason.contains("XCLOOM-HOT-ABI-CHANGED")
            && gen3_reason.contains("stored layout/cases changed")
            && gen3_reason.contains("GreetingModel"),
        "unexpected rebuild_reason: {:?}",
        gen3.rebuild_reason
    );
}

fn write_xcworkspace_cross_project_fixture(repo: &Path) {
    fs::create_dir_all(repo.join("MultiProj.xcworkspace/xcshareddata/xcschemes")).unwrap();
    fs::create_dir_all(repo.join("CoreFeature/CoreFeature.xcodeproj")).unwrap();
    fs::create_dir_all(repo.join("CoreFeature/Sources")).unwrap();
    fs::create_dir_all(repo.join("CoreFeature/Include")).unwrap();
    fs::create_dir_all(repo.join("WorkspaceHostApp/WorkspaceHostApp.xcodeproj")).unwrap();
    fs::create_dir_all(repo.join("WorkspaceHostApp/Sources")).unwrap();

    fs::write(
        repo.join("MultiProj.xcworkspace/contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version = "1.0">
   <Group location = "group:" name = "Modules">
      <FileRef location = "group:CoreFeature/CoreFeature.xcodeproj"></FileRef>
   </Group>
   <FileRef location = "group:WorkspaceHostApp/WorkspaceHostApp.xcodeproj"></FileRef>
</Workspace>
"#,
    )
    .unwrap();

    fs::write(
        repo.join("MultiProj.xcworkspace/xcshareddata/xcschemes/WorkspaceHostApp.xcscheme"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "1600" version = "1.7">
   <BuildAction parallelizeBuildables = "YES" buildImplicitDependencies = "YES">
      <BuildActionEntries>
         <BuildActionEntry buildForTesting = "YES" buildForRunning = "YES" buildForProfiling = "YES" buildForArchiving = "YES" buildForAnalyzing = "YES">
            <BuildableReference
               BuildableIdentifier = "primary"
               BlueprintIdentifier = "CF_TGT"
               BuildableName = "CoreFeature.framework"
               BlueprintName = "CoreFeature"
               ReferencedContainer = "container:CoreFeature/CoreFeature.xcodeproj">
            </BuildableReference>
         </BuildActionEntry>
         <BuildActionEntry buildForTesting = "YES" buildForRunning = "YES" buildForProfiling = "YES" buildForArchiving = "YES" buildForAnalyzing = "YES">
            <BuildableReference
               BuildableIdentifier = "primary"
               BlueprintIdentifier = "WHA_TGT"
               BuildableName = "WorkspaceHostApp.app"
               BlueprintName = "WorkspaceHostApp"
               ReferencedContainer = "container:WorkspaceHostApp/WorkspaceHostApp.xcodeproj">
            </BuildableReference>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
   <LaunchAction buildConfiguration = "Debug">
      <BuildableProductRunnable runnableDebuggingMode = "0">
         <BuildableReference
            BuildableIdentifier = "primary"
            BlueprintIdentifier = "WHA_TGT"
            BuildableName = "WorkspaceHostApp.app"
            BlueprintName = "WorkspaceHostApp"
            ReferencedContainer = "container:WorkspaceHostApp/WorkspaceHostApp.xcodeproj">
         </BuildableReference>
      </BuildableProductRunnable>
   </LaunchAction>
</Scheme>
"#,
    )
    .unwrap();

    fs::write(
        repo.join("CoreFeature/Include/core_c_math.h"),
        "#ifndef CORE_C_MATH_H\n#define CORE_C_MATH_H\nint core_feature_c_seed(void);\n#endif\n",
    )
    .unwrap();
    fs::write(
        repo.join("CoreFeature/Sources/core_c_math.c"),
        "#include \"core_c_math.h\"\nint core_feature_c_seed(void) { return 40; }\n",
    )
    .unwrap();
    fs::write(
        repo.join("CoreFeature/Sources/CoreFeature.swift"),
        r#"import Foundation

public struct CoreFeatureBanner: Sendable {
    public let title: String
    public let code: Int32

    public init(title: String) {
        self.title = title
        self.code = core_feature_c_seed() + 2
    }
}

@_cdecl("xcloom_core_feature_code")
public func xcloomCoreFeatureCode() -> Int32 {
    CoreFeatureBanner(title: "xcworkspace").code
}
"#,
    )
    .unwrap();

    fs::write(
        repo.join("CoreFeature/CoreFeature.xcodeproj/project.pbxproj"),
        r#"// !$*UTF8*$!
{
    archiveVersion = 1;
    objectVersion = 56;
    objects = {
        CF_SW = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/CoreFeature.swift; sourceTree = "<group>"; };
        CF_C = { isa = PBXFileReference; lastKnownFileType = sourcecode.c.c; path = Sources/core_c_math.c; sourceTree = "<group>"; };
        CF_H = { isa = PBXFileReference; lastKnownFileType = sourcecode.c.h; path = Include/core_c_math.h; sourceTree = "<group>"; };
        CF_PROD = { isa = PBXFileReference; explicitFileType = wrapper.framework; path = CoreFeature.framework; sourceTree = BUILT_PRODUCTS_DIR; };
        CF_GRP = { isa = PBXGroup; children = ( CF_SW, CF_C, CF_H, CF_PROD ); sourceTree = "<group>"; };
        CF_BF_SW = { isa = PBXBuildFile; fileRef = CF_SW; };
        CF_BF_C = { isa = PBXBuildFile; fileRef = CF_C; };
        CF_SRCS = { isa = PBXSourcesBuildPhase; files = ( CF_BF_SW, CF_BF_C ); };
        CF_CFG_DBG = {
            isa = XCBuildConfiguration;
            name = Debug;
            buildSettings = {
                PRODUCT_NAME = CoreFeature;
                PRODUCT_BUNDLE_IDENTIFIER = com.example.corefeature;
                MARKETING_VERSION = 1.0.0;
                CURRENT_PROJECT_VERSION = 1;
                IPHONEOS_DEPLOYMENT_TARGET = 17.0;
                SWIFT_VERSION = 5.0;
                SWIFT_OBJC_BRIDGING_HEADER = Include/core_c_math.h;
                HEADER_SEARCH_PATHS = ( "$(SRCROOT)/Include" );
            };
        };
        CF_CL = { isa = XCConfigurationList; buildConfigurations = ( CF_CFG_DBG ); defaultConfigurationName = Debug; };
        CF_TGT = {
            isa = PBXNativeTarget;
            name = CoreFeature;
            productName = CoreFeature;
            productReference = CF_PROD;
            productType = "com.apple.product-type.framework";
            buildConfigurationList = CF_CL;
            buildPhases = ( CF_SRCS );
            dependencies = ();
        };
        CF_PROJ_CL = { isa = XCConfigurationList; buildConfigurations = ( CF_CFG_DBG ); defaultConfigurationName = Debug; };
        CF_ROOT = { isa = PBXProject; mainGroup = CF_GRP; buildConfigurationList = CF_PROJ_CL; targets = ( CF_TGT ); };
    };
    rootObject = CF_ROOT;
}
"#,
    )
    .unwrap();

    fs::write(
        repo.join("WorkspaceHostApp/Sources/WorkspaceHostApp.swift"),
        r#"import Foundation
import CoreFeature

@_cdecl("xcloom_workspace_host_entry")
public func xcloomWorkspaceHostEntry() -> Int32 {
    let banner = CoreFeatureBanner(title: "host")
    return banner.code + xcloomCoreFeatureCode()
}

@main
struct WorkspaceHostAppMain {
    static func main() {
        _ = xcloomWorkspaceHostEntry()
    }
}
"#,
    )
    .unwrap();

    fs::write(
        repo.join("WorkspaceHostApp/WorkspaceHostApp.xcodeproj/project.pbxproj"),
        r#"// !$*UTF8*$!
{
    archiveVersion = 1;
    objectVersion = 56;
    objects = {
        WHA_SW = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/WorkspaceHostApp.swift; sourceTree = "<group>"; };
        WHA_PROD = { isa = PBXFileReference; explicitFileType = wrapper.application; path = WorkspaceHostApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
        WHA_CF_PROJ = { isa = PBXFileReference; lastKnownFileType = "wrapper.pb-project"; name = CoreFeature.xcodeproj; path = "../CoreFeature/CoreFeature.xcodeproj"; sourceTree = "<group>"; };
        WHA_CF_PROD_PROXY = {
            isa = PBXContainerItemProxy;
            containerPortal = WHA_CF_PROJ;
            proxyType = 2;
            remoteGlobalIDString = CF_PROD;
            remoteInfo = CoreFeature;
        };
        WHA_CF_REF_PROXY = {
            isa = PBXReferenceProxy;
            fileType = wrapper.framework;
            path = CoreFeature.framework;
            remoteRef = WHA_CF_PROD_PROXY;
            sourceTree = BUILT_PRODUCTS_DIR;
        };
        WHA_CF_TGT_PROXY = {
            isa = PBXContainerItemProxy;
            containerPortal = WHA_CF_PROJ;
            proxyType = 1;
            remoteGlobalIDString = CF_TGT;
            remoteInfo = CoreFeature;
        };
        WHA_DEP_CF = { isa = PBXTargetDependency; name = CoreFeature; targetProxy = WHA_CF_TGT_PROXY; };
        WHA_GRP = { isa = PBXGroup; children = ( WHA_SW, WHA_PROD, WHA_CF_PROJ, WHA_CF_REF_PROXY ); sourceTree = "<group>"; };
        WHA_BF_SW = { isa = PBXBuildFile; fileRef = WHA_SW; };
        WHA_BF_FW = { isa = PBXBuildFile; fileRef = WHA_CF_REF_PROXY; };
        WHA_BF_EMBED = { isa = PBXBuildFile; fileRef = WHA_CF_REF_PROXY; };
        WHA_SRCS = { isa = PBXSourcesBuildPhase; files = ( WHA_BF_SW ); };
        WHA_FWS = { isa = PBXFrameworksBuildPhase; files = ( WHA_BF_FW ); };
        WHA_EMBED = { isa = PBXCopyFilesBuildPhase; dstSubfolderSpec = 10; files = ( WHA_BF_EMBED ); name = "Embed Frameworks"; };
        WHA_CFG_DBG = {
            isa = XCBuildConfiguration;
            name = Debug;
            buildSettings = {
                PRODUCT_NAME = WorkspaceHostApp;
                PRODUCT_BUNDLE_IDENTIFIER = com.example.workspacehost;
                MARKETING_VERSION = 2.0.0;
                CURRENT_PROJECT_VERSION = 9;
                IPHONEOS_DEPLOYMENT_TARGET = 17.0;
                SWIFT_VERSION = 5.0;
            };
        };
        WHA_CL = { isa = XCConfigurationList; buildConfigurations = ( WHA_CFG_DBG ); defaultConfigurationName = Debug; };
        WHA_TGT = {
            isa = PBXNativeTarget;
            name = WorkspaceHostApp;
            productName = WorkspaceHostApp;
            productReference = WHA_PROD;
            productType = "com.apple.product-type.application";
            buildConfigurationList = WHA_CL;
            buildPhases = ( WHA_SRCS, WHA_FWS, WHA_EMBED );
            dependencies = ( WHA_DEP_CF );
        };
        WHA_PROJ_CL = { isa = XCConfigurationList; buildConfigurations = ( WHA_CFG_DBG ); defaultConfigurationName = Debug; };
        WHA_ROOT = { isa = PBXProject; mainGroup = WHA_GRP; buildConfigurationList = WHA_PROJ_CL; targets = ( WHA_TGT ); };
    };
    rootObject = WHA_ROOT;
}
"#,
    )
    .unwrap();
}

#[test]
fn preflight_direct_macos_xcworkspace_multi_xcodeproj_is_eligible() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("ws-preflight");
    write_xcworkspace_cross_project_fixture(&repo);

    let verdict_auto = preflight_direct_macos_eligibility(
        &repo,
        None,
        "WorkspaceHostApp",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    assert_eq!(
        verdict_auto,
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcWorkspace,
        }
    );

    let cfg = xcloom_core::config::XCLoomRepoConfig {
        workspace: "MultiProj.xcworkspace".into(),
        ..Default::default()
    };
    let verdict_cfg = preflight_direct_macos_eligibility(
        &repo,
        Some(&cfg),
        "",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    assert_eq!(
        verdict_cfg,
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcWorkspace,
        }
    );
}

/// A-2: the host app links `CoreFeature.framework` by an implicit built-products reference.
/// With one member producing it the edge resolves; when a second member also produces
/// `CoreFeature.framework`, the edge is ambiguous and preflight falls back naming both instead of
/// linking whichever project the workspace lists first.
#[test]
fn preflight_falls_back_on_ambiguous_cross_project_dependency() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("ws-ambiguous");
    write_xcworkspace_cross_project_fixture(&repo);
    let host_pbx = repo.join("WorkspaceHostApp/WorkspaceHostApp.xcodeproj/project.pbxproj");
    let host = fs::read_to_string(&host_pbx).unwrap();
    let host = host
        .replace(
            "WHA_BF_FW = { isa = PBXBuildFile; fileRef = WHA_CF_REF_PROXY; };",
            "WHA_BF_FW = { isa = PBXBuildFile; fileRef = WHA_CF_IMPLICIT; };\n        WHA_CF_IMPLICIT = { isa = PBXFileReference; lastKnownFileType = wrapper.framework; path = CoreFeature.framework; sourceTree = BUILT_PRODUCTS_DIR; };",
        );
    assert!(host.contains("WHA_CF_IMPLICIT"));
    fs::write(&host_pbx, host).unwrap();
    let preflight = |repo: &Path| {
        preflight_direct_macos_eligibility(
            repo,
            None,
            "WorkspaceHostApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        )
    };
    assert_eq!(
        preflight(&repo),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcWorkspace,
        },
        "one producer: the implicit reference resolves"
    );

    let fork = repo.join("CoreFeatureFork");
    fs::create_dir_all(fork.join("CoreFeature.xcodeproj")).unwrap();
    fs::create_dir_all(fork.join("Sources")).unwrap();
    fs::create_dir_all(fork.join("Include")).unwrap();
    for rel in [
        "CoreFeature.xcodeproj/project.pbxproj",
        "Sources/CoreFeature.swift",
        "Sources/core_c_math.c",
        "Include/core_c_math.h",
    ] {
        fs::copy(repo.join("CoreFeature").join(rel), fork.join(rel)).unwrap();
    }
    let ws = repo.join("MultiProj.xcworkspace/contents.xcworkspacedata");
    let contents = fs::read_to_string(&ws).unwrap().replace(
        "</Workspace>",
        "   <FileRef location = \"group:CoreFeatureFork/CoreFeature.xcodeproj\"></FileRef>\n</Workspace>",
    );
    fs::write(&ws, contents).unwrap();

    let DirectAutoPreflight::Fallback { reason } = preflight(&repo) else {
        panic!(
            "ambiguous dependency must fall back: {:?}",
            preflight(&repo)
        );
    };
    assert!(
        reason.contains("[cross-project-reference]")
            && reason.contains("ambiguous dependency 'CoreFeature.framework' matches 2 targets")
            && reason.contains("CoreFeature/CoreFeature.xcodeproj")
            && reason.contains("CoreFeatureFork/CoreFeature.xcodeproj"),
        "{reason}"
    );
}

/// A-2: an app with a unit-test bundle and one shared scheme. `scheme` is the inner XML of
/// `<Scheme>` after the build entries.
fn write_scheme_guard_fixture(repo: &Path, scheme_tail: &str) {
    let proj = repo.join("Demo.xcodeproj");
    fs::create_dir_all(proj.join("xcshareddata/xcschemes")).unwrap();
    fs::create_dir_all(repo.join("App")).unwrap();
    fs::create_dir_all(repo.join("Tests")).unwrap();
    fs::write(
        repo.join("App/App.swift"),
        "@main struct DemoApp { static func main() {} }\n",
    )
    .unwrap();
    fs::write(
        repo.join("Tests/DemoTests.swift"),
        "import XCTest\nfinal class DemoTests: XCTestCase { func testA() {} }\n",
    )
    .unwrap();
    fs::write(
        proj.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
  archiveVersion = 1; classes = {}; objectVersion = 56;
  objects = {
    A001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App/App.swift; sourceTree = "<group>"; };
    A002 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Tests/DemoTests.swift; sourceTree = "<group>"; };
    A003 = { isa = PBXFileReference; explicitFileType = wrapper.application; path = Demo.app; sourceTree = BUILT_PRODUCTS_DIR; };
    A004 = { isa = PBXFileReference; explicitFileType = wrapper.cfbundle; path = DemoTests.xctest; sourceTree = BUILT_PRODUCTS_DIR; };
    A005 = { isa = PBXGroup; children = (A001, A002, A003, A004); sourceTree = "<group>"; };
    A010 = { isa = PBXBuildFile; fileRef = A001; };
    A011 = { isa = PBXBuildFile; fileRef = A002; };
    A012 = { isa = PBXSourcesBuildPhase; files = (A010); };
    A013 = { isa = PBXSourcesBuildPhase; files = (A011); };
    A020 = { isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = Demo; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.schemeguard; SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SWIFT_VERSION = 5.0; }; };
    A021 = { isa = XCConfigurationList; buildConfigurations = (A020); defaultConfigurationName = Debug; };
    A022 = { isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = DemoTests; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.schemeguard.tests; SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SWIFT_VERSION = 5.0; }; };
    A023 = { isa = XCConfigurationList; buildConfigurations = (A022); defaultConfigurationName = Debug; };
    A030 = { isa = PBXNativeTarget; name = Demo; productName = Demo; productReference = A003; productType = "com.apple.product-type.application"; buildConfigurationList = A021; buildPhases = (A012); dependencies = (); };
    A031 = { isa = PBXNativeTarget; name = DemoTests; productName = DemoTests; productReference = A004; productType = "com.apple.product-type.bundle.unit-test"; buildConfigurationList = A023; buildPhases = (A013); dependencies = (); };
    A040 = { isa = XCBuildConfiguration; name = Debug; buildSettings = { SDKROOT = iphoneos; }; };
    A041 = { isa = XCConfigurationList; buildConfigurations = (A040); defaultConfigurationName = Debug; };
    A050 = { isa = PBXProject; buildConfigurationList = A041; mainGroup = A005; targets = (A030, A031); };
  };
  rootObject = A050;
}"#,
    )
    .unwrap();
    fs::write(
        proj.join("xcshareddata/xcschemes/Demo.xcscheme"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version = "1.7">
{scheme_tail}
</Scheme>
"#
        ),
    )
    .unwrap();
}

/// A-2: scheme contents the Direct engine does not reproduce make `--engine auto` fall back with
/// the exact reason (Build action pre/post-actions on build and test; Test action actions, test
/// plans, skipped or selected tests, and the test process's environment and arguments on test).
/// The same project with a plain scheme, or with only inert contents, stays Eligible.
#[test]
fn preflight_falls_back_on_scheme_contents_direct_does_not_reproduce() {
    const SH: &str = "Xcode.IDEStandardExecutionActionsCore.ExecutionActionType.ShellScriptAction";
    const MAIL: &str = "Xcode.IDEStandardExecutionActionsCore.ExecutionActionType.SendEmailAction";
    let action = |kind: &str, ty: &str, title: &str| {
        format!(
            r#"<{kind}><ExecutionAction ActionType = "{ty}"><ActionContent title = "{title}" scriptText = "true"></ActionContent></ExecutionAction></{kind}>"#
        )
    };
    let testable = |extra_attr: &str, inner: &str| {
        format!(
            r#"<Testables><TestableReference skipped = "NO"{extra_attr}><BuildableReference BlueprintName = "DemoTests" BuildableName = "DemoTests.xctest" ReferencedContainer = "container:Demo.xcodeproj"></BuildableReference>{inner}</TestableReference></Testables>"#
        )
    };
    let env = |key: &str, enabled: &str| {
        format!(
            r#"<EnvironmentVariables><EnvironmentVariable key = "{key}" value = "x" isEnabled = "{enabled}"></EnvironmentVariable></EnvironmentVariables>"#
        )
    };
    let scheme = |build_inner: &str, test_attr: &str, test_inner: &str, launch_inner: &str| {
        format!(
            r#"<BuildAction>{build_inner}<BuildActionEntries><BuildActionEntry buildForRunning = "YES" buildForTesting = "YES"><BuildableReference BlueprintName = "Demo" BuildableName = "Demo.app" ReferencedContainer = "container:Demo.xcodeproj"></BuildableReference></BuildActionEntry></BuildActionEntries></BuildAction>
<TestAction buildConfiguration = "Debug"{test_attr}>{test_inner}{}</TestAction>
<LaunchAction buildConfiguration = "Debug">{launch_inner}</LaunchAction>"#,
            if test_inner.contains("<Testables>") {
                String::new()
            } else {
                testable("", "")
            }
        )
    };
    let inherit = r#" shouldUseLaunchSchemeArgsEnv = "YES""#;
    let own = r#" shouldUseLaunchSchemeArgsEnv = "NO""#;
    // (label, scheme, build fallback, test fallback): `None` means Eligible.
    let cases: Vec<(&str, String, Option<&str>, Option<&str>)> = vec![
        ("plain", scheme("", inherit, "", ""), None, None),
        (
            "build pre-action (trusted build eligible; test still falls back)",
            scheme(&action("PreActions", SH, "Gen"), inherit, "", ""),
            None,
            Some("[scheme-action]: scheme 'Demo' BuildAction pre-action 'Gen'"),
        ),
        (
            "build post-action (trusted build eligible; test still falls back)",
            scheme(&action("PostActions", SH, ""), inherit, "", ""),
            None,
            Some("[scheme-action]: scheme 'Demo' BuildAction post-action 'untitled'"),
        ),
        (
            "test pre-action",
            scheme("", inherit, &action("PreActions", SH, "Seed DB"), ""),
            None,
            Some("[scheme-action]: scheme 'Demo' TestAction pre-action 'Seed DB'"),
        ),
        (
            "send-email build pre-action fails closed on build; launch pre-action ignored",
            scheme(&action("PreActions", MAIL, "Mail"), inherit, "", &action("PreActions", SH, "Launch")),
            Some("[scheme-action]: scheme 'Demo' BuildAction pre-action 'Mail'"),
            None,
        ),
        (
            "launch pre-action runs nowhere xcloom builds or tests",
            scheme("", inherit, "", &action("PreActions", SH, "Launch")),
            None,
            None,
        ),
        (
            "missing test plan on disk fails closed",
            scheme("", inherit, r#"<TestPlans><TestPlanReference reference = "container:Demo.xctestplan" default = "YES"></TestPlanReference></TestPlans>"#, ""),
            None,
            Some("[test-plan]: scheme 'Demo' test plan 'Demo.xctestplan': test plan 'Demo.xctestplan' does not exist"),
        ),
        (
            "skipped tests are natively supported",
            scheme("", inherit, &testable("", r#"<SkippedTests><Test Identifier = "DemoTests/testA()"></Test></SkippedTests>"#), ""),
            None,
            None,
        ),
        (
            "selected tests are natively supported",
            scheme("", inherit, &testable(r#" useTestSelectionWhitelist = "YES""#, r#"<SelectedTests><Test Identifier = "DemoTests/testA()"></Test></SelectedTests>"#), ""),
            None,
            None,
        ),
        (
            "launch environment the tests inherit is natively supported",
            scheme("", inherit, "", &env("API_BASE", "YES")),
            None,
            None,
        ),
        (
            "test arguments of a test action with its own are natively supported",
            scheme("", own, r#"<CommandLineArguments><CommandLineArgument argument = "-Secret abc" isEnabled = "YES"></CommandLineArgument></CommandLineArguments>"#, &env("IGNORED", "YES")),
            None,
            None,
        ),
        (
            "unresolved macro in test environment fails closed",
            scheme("", own, r#"<EnvironmentVariables><EnvironmentVariable key = "TOKEN" value = "$(UNRESOLVED_SECRET)" isEnabled = "YES"></EnvironmentVariable></EnvironmentVariables>"#, ""),
            None,
            Some("[test-environment]: scheme 'Demo' test environment variable 'TOKEN' references unresolved macro 'UNRESOLVED_SECRET'"),
        ),
        (
            "omitted shouldUseLaunchSchemeArgsEnv with env fails closed",
            scheme("", "", &env("API_BASE", "YES"), ""),
            None,
            Some("[test-environment]: scheme 'Demo' omits shouldUseLaunchSchemeArgsEnv while LaunchAction/TestAction defines environment variables or launch arguments"),
        ),
        (
            "disabled variables and launch environment the tests do not inherit",
            scheme("", own, &env("OFF", "NO"), &env("LAUNCH_ONLY", "YES")),
            None,
            None,
        ),
        (
            "test sanitizer option rejected on test only",
            scheme("", r#" shouldUseLaunchSchemeArgsEnv = "YES" enableAddressSanitizer = "YES""#, "", ""),
            None,
            Some(r#"[test-option]: scheme 'Demo' sets unsupported TestAction attribute enableAddressSanitizer="YES""#),
        ),
        (
            "test locale option rejected on test only",
            scheme("", r#" shouldUseLaunchSchemeArgsEnv = "YES" language = "fr""#, "", ""),
            None,
            Some(r#"[test-option]: scheme 'Demo' sets unsupported TestAction attribute language="fr""#),
        ),
        (
            "buildImplicitDependencies=NO rejected on both build and test",
            r#"<BuildAction buildImplicitDependencies = "NO"><BuildActionEntries><BuildActionEntry buildForRunning = "YES" buildForTesting = "YES"><BuildableReference BlueprintName = "Demo" BuildableName = "Demo.app" ReferencedContainer = "container:Demo.xcodeproj"></BuildableReference></BuildActionEntry></BuildActionEntries></BuildAction>
<TestAction buildConfiguration = "Debug" shouldUseLaunchSchemeArgsEnv = "YES"><Testables><TestableReference skipped = "NO"><BuildableReference BlueprintName = "DemoTests" BuildableName = "DemoTests.xctest" ReferencedContainer = "container:Demo.xcodeproj"></BuildableReference></TestableReference></Testables></TestAction>
<LaunchAction buildConfiguration = "Debug"></LaunchAction>"#.to_string(),
            Some(r#"[scheme-build-setting]: scheme 'Demo' sets BuildAction buildImplicitDependencies="NO""#),
            Some(r#"[scheme-build-setting]: scheme 'Demo' sets BuildAction buildImplicitDependencies="NO""#),
        ),
        (
            "launch sanitizer rejected on build only",
            r#"<BuildAction><BuildActionEntries><BuildActionEntry buildForRunning = "YES" buildForTesting = "YES"><BuildableReference BlueprintName = "Demo" BuildableName = "Demo.app" ReferencedContainer = "container:Demo.xcodeproj"></BuildableReference></BuildActionEntry></BuildActionEntries></BuildAction>
<TestAction buildConfiguration = "Debug" shouldUseLaunchSchemeArgsEnv = "YES"><Testables><TestableReference skipped = "NO"><BuildableReference BlueprintName = "DemoTests" BuildableName = "DemoTests.xctest" ReferencedContainer = "container:Demo.xcodeproj"></BuildableReference></TestableReference></Testables></TestAction>
<LaunchAction buildConfiguration = "Debug" enableAddressSanitizer = "YES"></LaunchAction>"#.to_string(),
            Some(r#"[scheme-build-setting]: scheme 'Demo' sets LaunchAction sanitizer enableAddressSanitizer="YES""#),
            None,
        ),
    ];
    for (i, (label, xml, build_want, test_want)) in cases.into_iter().enumerate() {
        let repo = tempfile::tempdir().unwrap();
        let repo = repo.path().join(format!("case{i}"));
        write_scheme_guard_fixture(&repo, &xml);
        let build = preflight_direct_macos_eligibility(
            &repo,
            None,
            "Demo",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        );
        let test = preflight_direct_macos_test_eligibility(
            &repo,
            None,
            "Demo",
            ApplePlatform::IosSimulator,
            &[],
            true,
            None,
        );
        for (what, verdict, want) in [("build", build, build_want), ("test", test, test_want)] {
            match (want, verdict) {
                (None, DirectAutoPreflight::Eligible { .. }) => {}
                (Some(want), DirectAutoPreflight::Fallback { reason }) => {
                    assert!(reason.contains(want), "{label} ({what}): {reason}")
                }
                (want, got) => panic!("{label} ({what}): want {want:?}, got {got:?}"),
            }
        }
    }

    // Untrusted builds MUST still fall back on BuildAction ShellScriptAction pre/post-actions.
    {
        let untrusted_td = tempfile::tempdir().unwrap();
        let untrusted_repo = untrusted_td.path().join("untrusted_pre");
        write_scheme_guard_fixture(
            &untrusted_repo,
            &scheme(&action("PreActions", SH, "Gen"), inherit, "", ""),
        );
        match preflight_direct_macos_eligibility(
            &untrusted_repo,
            None,
            "Demo",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            true,
            false,
            false,
            &[],
        ) {
            DirectAutoPreflight::Fallback { reason } => {
                assert!(
                    reason.contains("[scheme-action]: scheme 'Demo' BuildAction pre-action 'Gen'"),
                    "untrusted build pre-action must fail closed: {reason}"
                );
            }
            other => panic!("untrusted build pre-action must fail closed, got {other:?}"),
        }
    }

    // StoreKitConfigurationFileReference: valid confined `.storekit` stays Eligible on
    // ios-simulator, falls back as `[test-option]` on macOS, and falls back when unresolvable.
    let sk_td = tempfile::tempdir().unwrap();
    let sk_repo = sk_td.path().join("storekit_case");
    write_scheme_guard_fixture(
        &sk_repo,
        &scheme(
            "",
            inherit,
            r#"<StoreKitConfigurationFileReference identifier = "Demo.storekit"/>"#,
            "",
        ),
    );
    match preflight_direct_macos_test_eligibility(
        &sk_repo,
        None,
        "Demo",
        ApplePlatform::IosSimulator,
        &[],
        true,
        None,
    ) {
        DirectAutoPreflight::Fallback { reason } => {
            assert!(
                reason.contains("[test-option]") && reason.contains("could not be resolved"),
                "missing storekit must fall back: {reason}"
            );
        }
        other => panic!("missing storekit must fall back, got {other:?}"),
    }
    fs::write(sk_repo.join("Demo.storekit"), r#"{"identifier":"DEMO"}"#).unwrap();
    match preflight_direct_macos_test_eligibility(
        &sk_repo,
        None,
        "Demo",
        ApplePlatform::IosSimulator,
        &[],
        true,
        None,
    ) {
        DirectAutoPreflight::Eligible { .. } => {}
        other => panic!("valid confined storekit on ios-simulator must stay Eligible: {other:?}"),
    }
    match preflight_direct_macos_test_eligibility(
        &sk_repo,
        None,
        "Demo",
        ApplePlatform::MacOs,
        &[],
        true,
        None,
    ) {
        DirectAutoPreflight::Fallback { reason } => {
            assert!(
                reason.contains("[test-option]") && reason.contains("ios-simulator"),
                "storekit on macOS test preflight must fall back: {reason}"
            );
        }
        other => panic!("storekit on macOS test preflight must fall back, got {other:?}"),
    }
}

/// A-2 round 2: `xcloom archive` runs the scheme's Archive action pre- and post-actions, so an
/// archive preflight falls back on them while a build of the same scheme stays Eligible; a scheme
/// file that does not parse fails both closed; a scheme name with path syntax resolves no scheme
/// file and is not silently treated as a plain build.
#[test]
fn preflight_checks_archive_actions_and_unparsable_schemes() {
    const SH: &str = "Xcode.IDEStandardExecutionActionsCore.ExecutionActionType.ShellScriptAction";
    let entries = r#"<BuildAction><BuildActionEntries><BuildActionEntry buildForRunning = "YES" buildForArchiving = "YES"><BuildableReference BlueprintName = "Demo" BuildableName = "Demo.app" ReferencedContainer = "container:Demo.xcodeproj"></BuildableReference></BuildActionEntry></BuildActionEntries></BuildAction>"#;
    let verdicts = |tail: &str, scheme: &str| {
        let td = tempfile::tempdir().unwrap();
        let repo = td.path().join("repo");
        write_scheme_guard_fixture(&repo, tail);
        let run = |mode: &str| {
            preflight_direct_macos_eligibility(
                &repo,
                None,
                scheme,
                ApplePlatform::Ios,
                "Debug",
                mode,
                false,
                true,
                false,
                &[],
            )
        };
        (run("build"), run("archive"))
    };

    let (build, archive) = verdicts(
        &format!(
            r#"{entries}<ArchiveAction buildConfiguration = "Debug"><PostActions><ExecutionAction ActionType = "{SH}"><ActionContent title = "Upload dSYMs" scriptText = "true"></ActionContent></ExecutionAction></PostActions></ArchiveAction>"#
        ),
        "Demo",
    );
    assert!(
        matches!(build, DirectAutoPreflight::Eligible { .. }),
        "build: {build:?}"
    );
    match archive {
        DirectAutoPreflight::Fallback { reason } => assert!(
            reason.contains(
                "[scheme-action]: scheme 'Demo' ArchiveAction post-action 'Upload dSYMs'"
            ),
            "{reason}"
        ),
        other => panic!("archive: {other:?}"),
    }

    let (build, archive) = verdicts(
        &format!(r#"{entries}<ArchiveAction buildConfiguration = "Debug">"#),
        "Demo",
    );
    for (mode, verdict) in [("build", build), ("archive", archive)] {
        match verdict {
            DirectAutoPreflight::Fallback { reason } => assert!(
                reason.contains("[scheme-action]: scheme 'Demo' could not be parsed: </Scheme> closes <ArchiveAction>"),
                "{mode}: {reason}"
            ),
            other => panic!("{mode}: {other:?}"),
        }
    }

    let (build, _) = verdicts(entries, "../Demo.xcodeproj/xcshareddata/xcschemes/Demo");
    assert!(
        !matches!(build, DirectAutoPreflight::Eligible { .. }),
        "a scheme name with path syntax must not build: {build:?}"
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn direct_macos_xcworkspace_cross_project_framework_oracle() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("ws-oracle");
    write_xcworkspace_cross_project_fixture(&repo);

    let work_dir = td.path().join("work");
    let cache_dir = td.path().join("cache");
    let mut opts =
        MacosDirectBuildOptions::new(repo.join("MultiProj.xcworkspace"), &work_dir, &cache_dir);
    opts.platform = ApplePlatform::IosSimulator;
    opts.configuration = "Debug".into();
    opts.signing_material = SigningMaterial::AdHoc;
    opts.code_sign = true;

    let res = build_macos_direct(&opts)
        .expect("direct_macos must build multi-.xcodeproj .xcworkspace with zero xcodebuild");
    assert_eq!(res.project_kind, LinuxProjectKind::XcWorkspace);
    assert_eq!(res.target_name, "WorkspaceHostApp");
    assert_eq!(res.bundle_id, "com.example.workspacehost");
    assert_eq!(res.compiled_swift_targets, 2);

    let app_bin = res.app_path.join("WorkspaceHostApp");
    let embedded_fw_dir = res.app_path.join("Frameworks/CoreFeature.framework");
    let embedded_fw_bin = embedded_fw_dir.join("CoreFeature");
    let embedded_fw_plist = embedded_fw_dir.join("Info.plist");
    assert!(
        app_bin.is_file(),
        "missing main app Mach-O at {}",
        app_bin.display()
    );
    assert!(
        embedded_fw_bin.is_file(),
        "missing embedded CoreFeature.framework Mach-O at {}",
        embedded_fw_bin.display()
    );
    assert!(
        embedded_fw_plist.is_file(),
        "missing embedded CoreFeature.framework/Info.plist"
    );
    for forbidden in ["Headers", "PrivateHeaders", "Modules", "BCSymbolMaps"] {
        assert!(
            !embedded_fw_dir.join(forbidden).exists(),
            "embedded framework must not contain {forbidden}"
        );
    }

    // Verify exported & imported Mach-O symbols across the two `.xcodeproj` projects.
    let nm_fw = Command::new("/usr/bin/nm")
        .args(["-gU", embedded_fw_bin.to_str().unwrap()])
        .output()
        .expect("running /usr/bin/nm on CoreFeature.framework/CoreFeature");
    assert!(
        nm_fw.status.success(),
        "nm -gU CoreFeature failed: {}",
        String::from_utf8_lossy(&nm_fw.stderr)
    );
    let fw_syms = String::from_utf8_lossy(&nm_fw.stdout);
    assert!(
        fw_syms.contains("_xcloom_core_feature_code"),
        "CoreFeature.framework must export _xcloom_core_feature_code, got:\n{fw_syms}"
    );
    assert!(
        fw_syms.contains("_core_feature_c_seed"),
        "CoreFeature.framework must include compiled C symbol _core_feature_c_seed, got:\n{fw_syms}"
    );

    let nm_app_def = Command::new("/usr/bin/nm")
        .args(["-gU", app_bin.to_str().unwrap()])
        .output()
        .expect("running /usr/bin/nm -gU on WorkspaceHostApp");
    assert!(nm_app_def.status.success());
    let app_def_syms = String::from_utf8_lossy(&nm_app_def.stdout);
    assert!(
        app_def_syms.contains("_xcloom_workspace_host_entry"),
        "WorkspaceHostApp must export _xcloom_workspace_host_entry, got:\n{app_def_syms}"
    );

    let nm_app_undef = Command::new("/usr/bin/nm")
        .args(["-u", app_bin.to_str().unwrap()])
        .output()
        .expect("running /usr/bin/nm -u on WorkspaceHostApp");
    assert!(nm_app_undef.status.success());
    let app_undef_syms = String::from_utf8_lossy(&nm_app_undef.stdout);
    assert!(
        app_undef_syms.contains("11CoreFeature")
            && app_undef_syms.contains("CoreFeature0aB6BannerV"),
        "WorkspaceHostApp must dynamically reference CoreFeature Swift symbols from CoreFeature.framework, got:\n{app_undef_syms}"
    );

    let otool_out = Command::new("/usr/bin/otool")
        .args(["-L", app_bin.to_str().unwrap()])
        .output()
        .expect("running /usr/bin/otool -L on WorkspaceHostApp");
    assert!(otool_out.status.success());
    let otool_txt = String::from_utf8_lossy(&otool_out.stdout);
    assert!(
        otool_txt.contains("@rpath/CoreFeature.framework/CoreFeature"),
        "WorkspaceHostApp LC_LOAD_DYLIB must reference @rpath/CoreFeature.framework/CoreFeature, got:\n{otool_txt}"
    );

    // Verify Apple `codesign --verify --deep --strict` on the sealed `.app` bundle + embedded `.framework`.
    let cs = Command::new("/usr/bin/codesign")
        .args([
            "--verify",
            "--deep",
            "--strict",
            res.app_path.to_str().unwrap(),
        ])
        .output()
        .expect("running /usr/bin/codesign --verify --deep --strict");
    assert!(
        cs.status.success(),
        "codesign --verify --deep --strict failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&cs.stdout),
        String::from_utf8_lossy(&cs.stderr)
    );

    // Warm rebuild must reuse cached targets cleanly with zero re-compilation.
    let warm = build_macos_direct(&opts).expect("warm .xcworkspace direct build must succeed");
    assert_eq!(warm.cached_swift_targets, 2);
    assert_eq!(warm.compiled_swift_targets, 0);
}

#[test]
fn run_script_cache_signature_invalidates_when_exported_build_settings_change() {
    use super::bundle::{run_trusted_shell_script_phases, ScriptPhaseEnv};
    use crate::pbxproj_build::{PbxScriptStage, PbxShellScriptPhase, ResolvedPbxTarget};

    let td = tempfile::tempdir().unwrap();
    let src_root = td.path().join("repo");
    let work_dir = td.path().join("work");
    let products_dir = td.path().join("products");
    let bundle_dir = products_dir.join("Demo.app");
    fs::create_dir_all(&src_root).unwrap();
    fs::create_dir_all(&work_dir).unwrap();
    fs::create_dir_all(&bundle_dir).unwrap();

    let tc = MacosDirectToolchain {
        developer_dir: td.path().join("Dev"),
        toolchain_usr_dir: td.path().join("Dev/usr"),
        platform: ApplePlatform::IosSimulator,
        sdk_path: td.path().join("SDK"),
        sdk_version: "18.0".into(),
        sdk_build_version: "22A000".into(),
        xcode_product_build: "16A000".into(),
        host_os_build: "24A000".into(),
        sdk_manifest: xcloom_core::toolchain::SdkManifest {
            platform: "iphonesimulator".into(),
            canonical_name: "iphonesimulator18.0".into(),
            sdk_version: "18.0".into(),
            sdk_build_version: "22A000".into(),
            dt_xcode: None,
            dt_xcode_build: None,
            xcode_is_beta: false,
            default_deployment_target: "18.0".into(),
            min_deployment_target: None,
            max_deployment_target: None,
            build_version_platform_id: 7,
            swift_interface_compiler_version: None,
            swift_concurrency_min_target: None,
            swift_os_runtime_min_target: None,
            swift_compat_not_needed_starting_in: BTreeMap::new(),
        },
        swiftc_bin: td.path().join("swiftc"),
        swift_frontend_bin: None,
        swift_bin: td.path().join("swift"),
        clang_bin: td.path().join("clang"),
        ld_bin: td.path().join("ld"),
        ar_bin: td.path().join("ar"),
        actool_bin: td.path().join("actool"),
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
        platform_dev_dir: td.path().join("Platform"),
        xctest_agent_bin: None,
        testing_plugin_dir: None,
        swift_version: "6.0".into(),
        clang_version: "16.0".into(),
        frontend_plugin_args: Vec::new(),
    };

    let phase = PbxShellScriptPhase {
        name: "EmitMarketingVersion".into(),
        shell_path: "/bin/sh".into(),
        shell_script: r#"printf '%s' "$MARKETING_VERSION" > "$SCRIPT_OUTPUT_FILE_0""#.into(),
        input_paths: Vec::new(),
        input_file_list_paths: Vec::new(),
        output_paths: vec!["$(DERIVED_FILE_DIR)/version.txt".into()],
        output_file_list_paths: Vec::new(),
        run_only_for_deployment_postprocessing: false,
        based_on_dependency_analysis: true,
        stage: PbxScriptStage::PreCompile,
    };

    let mut settings = BTreeMap::new();
    settings.insert("MARKETING_VERSION".into(), "1.0.0".into());
    settings.insert(
        "PRODUCT_BUNDLE_IDENTIFIER".into(),
        "com.example.demo".into(),
    );

    let mut target = ResolvedPbxTarget {
        id: "T1".into(),
        name: "Demo".into(),
        product_name: "Demo".into(),
        module_name: "Demo".into(),
        product_type: "com.apple.product-type.application".into(),
        bundle_id: "com.example.demo".into(),
        marketing_version: "1.0.0".into(),
        current_project_version: "1".into(),
        deployment_target: "18.0".into(),
        explicit_deployment_target: None,
        infoplist_file: None,
        info_plist_properties: plist::Dictionary::new(),
        generate_infoplist: false,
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
        shell_script_phases: vec![phase.clone()],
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
        build_settings: settings,
        settings_diagnostics: Vec::new(),
    };

    let out_file = work_dir.join("derived/version.txt");
    let cas_dir = td.path().join("cas");
    let mc_dir = td.path().join("mc");
    fs::create_dir_all(&cas_dir).unwrap();
    fs::create_dir_all(&mc_dir).unwrap();
    let stat_cache = StatHashCache::load(&cas_dir);
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let script_ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cas_dir,
        global_cache_dir: None,
        shared_module_cache: &mc_dir,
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
    let run_once = |t: &ResolvedPbxTarget| {
        run_trusted_shell_script_phases(
            std::slice::from_ref(&phase),
            PbxScriptStage::PreCompile,
            &ScriptPhaseEnv {
                target: t,
                source_root: &src_root,
                project_path: None,
                target_work_dir: &work_dir,
                products_dir: &products_dir,
                bundle_dir: &bundle_dir,
                bundle_rel_name: "Demo.app",
                bundle_id: "com.example.demo",
                configuration: "Debug",
                is_archive: false,
                tc: &tc,
                script_env: &BTreeMap::new(),
            },
            &script_ctx,
        )
        .unwrap()
    };

    let r1 = run_once(&target);
    assert!(r1.any_executed, "cold Run Script phase must execute");
    assert_eq!(fs::read_to_string(&out_file).unwrap(), "1.0.0");

    let r2 = run_once(&target);
    assert!(
        !r2.any_executed,
        "identical build settings must hit Run Script cache"
    );

    target
        .build_settings
        .insert("MARKETING_VERSION".into(), "2.0.0".into());
    let r3 = run_once(&target);
    assert!(
        r3.any_executed,
        "changing exported MARKETING_VERSION must invalidate Run Script stamp"
    );
    assert_eq!(fs::read_to_string(&out_file).unwrap(), "2.0.0");
}

#[test]
fn cst_layout_skeleton_catches_inferred_types_enum_cases_and_vtable_changes_and_missing_baseline_fails_closed(
) {
    use super::hot::{
        build_direct_hot_dylib, hot_object_file_name, hot_run_unique_id, DirectHotIndex,
        DirectHotPatchOptions, DirectHotTargetEntry,
    };
    let extract_type_skeletons = |src: &str| {
        xcloom_core::swift_syntax::extract_swift_branch_safety_surface(src)
            .unwrap()
            .type_layout_skeletons
    };

    // 1. Inferred stored property type change (`@State var count = 0` -> `= ""`, `[Int]()` -> `[String]()`).
    let inferred_v1 = r#"
struct CounterView: View {
    @State private var count = 0
    var items = [Int]()
    var body: some View { Text("\(count)") }
}
"#;
    let inferred_v2_str = r#"
struct CounterView: View {
    @State private var count = ""
    var items = [Int]()
    var body: some View { Text(count) }
}
"#;
    let inferred_v3_arr = r#"
struct CounterView: View {
    @State private var count = 0
    var items = [String]()
    var body: some View { Text("\(count)") }
}
"#;
    assert_ne!(
        extract_type_skeletons(inferred_v1),
        extract_type_skeletons(inferred_v2_str),
        "inferred stored property `= 0` -> `= \"\"` must trigger full rebuild"
    );
    assert_ne!(
        extract_type_skeletons(inferred_v1),
        extract_type_skeletons(inferred_v3_arr),
        "inferred stored property `[Int]()` -> `[String]()` must trigger full rebuild"
    );

    // 2. Enum case additions, removals, and reorderings must trigger full rebuild,
    //    while computed property body edits inside an enum keep the layout equal.
    let enum_v1 = r#"
enum Route {
    case home
    case detail(id: Int)
    var title: String {
        switch self {
        case .home: return "Home"
        case .detail: return "Detail"
        }
    }
}
"#;
    let enum_v2_body = r#"
enum Route {
    case home
    case detail(id: Int)
    var title: String {
        switch self {
        case .home: return "Start"
        case .detail: return "Info"
        }
    }
}
"#;
    let enum_v3_added = r#"
enum Route {
    case home
    case detail(id: Int)
    case settings
    var title: String { "" }
}
"#;
    let enum_v4_reordered = r#"
enum Route {
    case detail(id: Int)
    case home
    var title: String { "" }
}
"#;
    assert_eq!(
        extract_type_skeletons(enum_v1),
        extract_type_skeletons(enum_v2_body),
        "enum method/switch body edit must keep layout equal"
    );
    assert_ne!(
        extract_type_skeletons(enum_v1),
        extract_type_skeletons(enum_v3_added),
        "adding an enum case must trigger full rebuild"
    );
    assert_ne!(
        extract_type_skeletons(enum_v1),
        extract_type_skeletons(enum_v4_reordered),
        "reordering enum cases must trigger full rebuild"
    );

    // 3. Non-final class vtable methods: body edits keep layout equal; adding or reordering
    //    non-final methods triggers full rebuild. Final class method additions do not have vtable slots.
    let class_v1 = r#"
class ViewModel {
    var score: Int = 0
    func render() -> Int { return score + 1 }
    func reset() { score = 0 }
}
"#;
    let class_v2_body = r#"
class ViewModel {
    var score: Int = 42
    func render() -> Int { return score * 2 }
    func reset() { score = 1 }
}
"#;
    let class_v3_added = r#"
class ViewModel {
    var score: Int = 0
    func render() -> Int { return score + 1 }
    func reset() { score = 0 }
    func refresh() {}
}
"#;
    let class_v4_reordered = r#"
class ViewModel {
    var score: Int = 0
    func reset() { score = 0 }
    func render() -> Int { return score + 1 }
}
"#;
    assert_eq!(
        extract_type_skeletons(class_v1),
        extract_type_skeletons(class_v2_body),
        "non-final class method body edit must stay hot-patchable"
    );
    assert_ne!(
        extract_type_skeletons(class_v1),
        extract_type_skeletons(class_v3_added),
        "adding a non-final class vtable method must trigger full rebuild"
    );
    assert_ne!(
        extract_type_skeletons(class_v1),
        extract_type_skeletons(class_v4_reordered),
        "reordering non-final class vtable methods must trigger full rebuild"
    );

    let final_v1 = "final class Leaf { func a() {} }\n";
    let final_v2 = "final class Leaf {\n func a() {}\n func b() {}\n}\n";
    assert_eq!(
        extract_type_skeletons(final_v1),
        extract_type_skeletons(final_v2),
        "final class has no vtable slots"
    );

    // 4. `build_direct_hot_dylib` fails closed (`requires_full_rebuild == true`,
    //    `XCLOOM-HOT-ABI-CHANGED`) when a persisted `DirectHotIndex` has no verifiable baseline
    //    code image for binary Mach-O ABI verification.
    for (label, before, after) in [
        ("inferred-type", inferred_v1, inferred_v2_str),
        ("enum-reorder", enum_v1, enum_v4_reordered),
        ("class-vtable-add", class_v1, class_v3_added),
    ] {
        use sha2::{Digest, Sha256};

        let td = tempfile::tempdir().unwrap();
        let src_root = td.path().join("repo");
        let work_dir = td.path().join("work");
        fs::create_dir_all(src_root.join("Sources")).unwrap();
        fs::create_dir_all(&work_dir).unwrap();
        let rel = "Sources/File.swift".to_string();
        let abs = src_root.join(&rel);
        fs::write(&abs, before).unwrap();
        let before_hash = hex::encode(Sha256::digest(before.as_bytes()));
        let mut file_hashes = BTreeMap::new();
        file_hashes.insert(rel.clone(), before_hash);
        let idx = DirectHotIndex {
            version: 3,
            source_root: src_root.clone(),
            developer_dir: td.path().join("Dev"),
            sdk_path: td.path().join("SDK"),
            sdk_version: "18.0".into(),
            default_platform: "ios-simulator".into(),
            shared_module_cache: work_dir.join("mc"),
            targets: vec![DirectHotTargetEntry {
                target_name: "Demo".into(),
                module_name: "Demo".into(),
                triple: "arm64-apple-ios18.0-simulator".into(),
                platform: "ios-simulator".into(),
                min_os: "18.0".into(),
                enable_testability: true,
                swift_files_rel: vec![rel.clone()],
                file_hashes,
                ..DirectHotTargetEntry::default()
            }],
            ..DirectHotIndex::default()
        };
        fs::write(
            work_dir.join("hot-index.json"),
            serde_json::to_string_pretty(&idx).unwrap(),
        )
        .unwrap();

        fs::write(&abs, after).unwrap();
        let hot_opts = DirectHotPatchOptions {
            run: Default::default(),
            work_dir: work_dir.clone(),
            file_path: PathBuf::new(),
            scheme_or_target: None,
            platform: None,
            out_dylib: None,
            developer_dir: None,
            team_id: String::new(),
            signing_material: SigningMaterial::AdHoc,
        };
        let res = build_direct_hot_dylib(&hot_opts)
            .expect("binary ABI guard should return requires_full_rebuild result");
        assert!(
            res.requires_full_rebuild,
            "case '{label}' must set requires_full_rebuild = true"
        );
        assert!(
            res.rebuild_reason
                .as_deref()
                .unwrap_or("")
                .contains("XCLOOM-HOT-ABI-CHANGED"),
            "case '{label}' must report XCLOOM-HOT-ABI-CHANGED: {:?}",
            res.rebuild_reason
        );
    }

    // 5. Concurrent hot object naming includes PID and distinct per-run unique IDs (B14).
    let id1 = hot_run_unique_id();
    let id2 = hot_run_unique_id();
    assert_ne!(id1, id2);
    let pid_prefix = format!("p{}_", std::process::id());
    assert!(
        id1.starts_with(&pid_prefix),
        "run id must include PID: {id1}"
    );
    let o1 = hot_object_file_name("App", "Sources/View.swift", "View", &id1, 0);
    let o2 = hot_object_file_name("App", "Sources/View.swift", "View", &id2, 0);
    assert_ne!(o1, o2);
}

#[test]
fn link_cache_key_preserves_input_order_and_actool_key_follows_symlinks_with_cycle_guard() {
    let td = tempfile::tempdir().unwrap();
    let a = td.path().join("libFirst.a");
    let b = td.path().join("libSecond.a");
    fs::write(&a, b"!<arch>\nfirst-archive-symbols").unwrap();
    fs::write(&b, b"!<arch>\nsecond-archive-symbols").unwrap();

    let tc_domain = [0x99u8; 32];
    let flags = vec!["-ObjC".to_string()];
    let k_ab = compute_link_cache_key(
        &tc_domain,
        "arm64-apple-ios18.0-simulator",
        false,
        false,
        true,
        None,
        td.path(),
        &flags,
        &[a.clone(), b.clone()],
    )
    .unwrap();
    let k_ba = compute_link_cache_key(
        &tc_domain,
        "arm64-apple-ios18.0-simulator",
        false,
        false,
        true,
        None,
        td.path(),
        &flags,
        &[b, a],
    )
    .unwrap();
    assert_ne!(
        k_ab, k_ba,
        "link cache key must preserve command-line link order [a, b] != [b, a]"
    );

    // B13: symlinked file and symlinked directory in `.xcassets` invalidate `Assets.car`,
    // and cyclic directory symlinks terminate cleanly.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let repo = td.path().join("symlink-repo");
        let assets = repo.join("App/Assets.xcassets");
        let icon_set = assets.join("AppIcon.imageset");
        let external = td.path().join("shared-assets");
        let shared_dir = external.join("Banner.imageset");
        fs::create_dir_all(&icon_set).unwrap();
        fs::create_dir_all(&shared_dir).unwrap();

        let ext_icon = external.join("icon.png");
        fs::write(&ext_icon, b"PNG-v1").unwrap();
        fs::write(shared_dir.join("banner.png"), b"BANNER-v1").unwrap();
        symlink(&ext_icon, icon_set.join("icon.png")).unwrap();
        symlink(&shared_dir, assets.join("Banner.imageset")).unwrap();
        // Add a cyclic directory symlink pointing back to the catalog root.
        symlink(&assets, assets.join("CycleBack")).unwrap();

        let calc = || {
            compute_actool_cache_key(
                std::slice::from_ref(&assets),
                &repo,
                Some("AppIcon"),
                None,
                None,
                ApplePlatform::IosSimulator,
                "18.0",
                "16A000",
                &["iphone".into()],
                "en",
            )
            .unwrap()
        };
        let k1 = calc();
        fs::write(&ext_icon, b"PNG-v2").unwrap();
        let k2 = calc();
        assert_ne!(
            k1, k2,
            "editing target of symlinked asset file must invalidate actool key"
        );

        fs::write(shared_dir.join("banner.png"), b"BANNER-v2").unwrap();
        let k3 = calc();
        assert_ne!(
            k2, k3,
            "editing file inside symlinked asset directory must invalidate actool key"
        );
    }
}

#[test]
fn nested_xcworkspace_referencing_sibling_project_confined_identically_in_preflight_and_build() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("monorepo");
    let app_dir = repo.join("App");
    let shared_dir = repo.join("Shared");
    let ws_dir = app_dir.join("App.xcworkspace");
    let app_xp = app_dir.join("App.xcodeproj");
    let shared_xp = shared_dir.join("Shared.xcodeproj");
    fs::create_dir_all(&ws_dir).unwrap();
    fs::create_dir_all(&app_xp).unwrap();
    fs::create_dir_all(&shared_xp).unwrap();
    fs::create_dir_all(app_dir.join("Sources")).unwrap();
    fs::create_dir_all(shared_dir.join("Sources")).unwrap();

    fs::write(
        app_dir.join("Sources/Main.swift"),
        "@main struct App { static func main() {} }\n",
    )
    .unwrap();
    fs::write(
        shared_dir.join("Sources/Shared.swift"),
        "public let sharedVal = 1\n",
    )
    .unwrap();

    fs::write(
        ws_dir.join("contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version = "1.0">
   <FileRef location = "group:../Shared/Shared.xcodeproj"></FileRef>
   <FileRef location = "group:App.xcodeproj"></FileRef>
</Workspace>
"#,
    )
    .unwrap();

    let minimal_pbx = |name: &str, ptype: &str, src: &str| {
        format!(
            r#"// !$*UTF8*$!
{{
    archiveVersion = 1;
    objectVersion = 56;
    objects = {{
        SRC = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = "{src}"; sourceTree = "<group>"; }};
        PROD = {{ isa = PBXFileReference; explicitFileType = wrapper.application; path = "{name}"; sourceTree = BUILT_PRODUCTS_DIR; }};
        GRP = {{ isa = PBXGroup; children = ( SRC, PROD ); sourceTree = "<group>"; }};
        BF = {{ isa = PBXBuildFile; fileRef = SRC; }};
        SRCS = {{ isa = PBXSourcesBuildPhase; files = ( BF ); }};
        CFG = {{
            isa = XCBuildConfiguration;
            name = Debug;
            buildSettings = {{
                PRODUCT_NAME = {name};
                PRODUCT_BUNDLE_IDENTIFIER = com.example.{name};
                IPHONEOS_DEPLOYMENT_TARGET = 17.0;
                SWIFT_VERSION = 5.0;
            }};
        }};
        CL = {{ isa = XCConfigurationList; buildConfigurations = ( CFG ); defaultConfigurationName = Debug; }};
        TGT = {{
            isa = PBXNativeTarget;
            name = {name};
            productName = {name};
            productReference = PROD;
            productType = "{ptype}";
            buildConfigurationList = CL;
            buildPhases = ( SRCS );
        }};
        ROOT = {{ isa = PBXProject; mainGroup = GRP; buildConfigurationList = CL; targets = ( TGT ); }};
    }};
    rootObject = ROOT;
}}
"#
        )
    };
    fs::write(
        app_xp.join("project.pbxproj"),
        minimal_pbx(
            "NestedApp",
            "com.apple.product-type.application",
            "Sources/Main.swift",
        ),
    )
    .unwrap();
    fs::write(
        shared_xp.join("project.pbxproj"),
        minimal_pbx(
            "SharedLib",
            "com.apple.product-type.library.static",
            "Sources/Shared.swift",
        ),
    )
    .unwrap();

    // Repo root marker (`.xcloom.json` pointing to nested `App/App.xcworkspace`).
    fs::write(
        repo.join(".xcloom.json"),
        r#"{"workspace": "App/App.xcworkspace"}"#,
    )
    .unwrap();
    let vcfg = xcloom_core::config::XCLoomRepoConfig {
        workspace: "App/App.xcworkspace".into(),
        ..Default::default()
    };

    // 1. Preflight accepts `App/App.xcworkspace -> ../Shared/Shared.xcodeproj` under repo root.
    let pre = preflight_direct_macos_eligibility(
        &repo,
        Some(&vcfg),
        "NestedApp",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    assert_eq!(
        pre,
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcWorkspace,
        }
    );

    // 2. Build loader resolves the EXACT same confine root and parses cleanly without failing.
    let cache_dir = td.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();
    let stat_cache = StatHashCache::load(&cache_dir);
    let confine = super::preflight::resolve_workspace_confine_root(&ws_dir, &ws_dir);
    assert_eq!(
        confine.as_deref(),
        Some(fs::canonicalize(&repo).unwrap().as_path())
    );
    let graph = super::preflight::load_or_parse_xcworkspace_cached_confined(
        &ws_dir,
        confine.as_deref(),
        Some("NestedApp"),
        "Debug",
        ApplePlatform::IosSimulator,
        "18.0",
        &BTreeMap::new(),
        &cache_dir,
        &stat_cache,
    )
    .expect("build workspace loader must confine identically to preflight");
    assert_eq!(graph.merged_project.targets.len(), 2);

    // 3. Escaping ABOVE the repository root (`../../Outside/Evil.xcodeproj`) is STILL rejected
    //    by both preflight and build loader.
    fs::write(
        ws_dir.join("contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version = "1.0">
   <FileRef location = "group:../../Outside/Evil.xcodeproj"></FileRef>
</Workspace>
"#,
    )
    .unwrap();
    let pre_escape = preflight_direct_macos_eligibility(
        &repo,
        Some(&vcfg),
        "NestedApp",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    assert!(matches!(pre_escape, DirectAutoPreflight::Fallback { .. }));
    let build_escape = super::preflight::load_or_parse_xcworkspace_cached_confined(
        &ws_dir,
        confine.as_deref(),
        Some("NestedApp"),
        "Debug",
        ApplePlatform::IosSimulator,
        "18.0",
        &BTreeMap::new(),
        &cache_dir,
        &stat_cache,
    );
    assert!(
        build_escape.is_err(),
        "escape outside repo root must remain rejected"
    );
}

#[test]
fn pbxproj_script_stages_split_pre_resources_and_post_resources() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("PhaseOrderApp");
    let proj_dir = repo.join("PhaseOrderApp.xcodeproj");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(repo.join("Resources")).unwrap();
    fs::write(
        repo.join("Sources/Main.swift"),
        "@main struct PhaseOrderMain { static func main() {} }\n",
    )
    .unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Main.swift; sourceTree = "<group>"; };
		F002 = {isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = GeneratedConfig.plist; sourceTree = "<group>"; };
		B001 = {isa = PBXBuildFile; fileRef = F001; };
		B002 = {isa = PBXBuildFile; fileRef = F002; };
		GSRC = {isa = PBXGroup; children = (F001,); path = Sources; sourceTree = "<group>"; };
		GRES = {isa = PBXGroup; children = (F002,); path = Resources; sourceTree = "<group>"; };
		GROOT = {isa = PBXGroup; children = (GSRC, GRES,); sourceTree = "<group>"; };
		P_PRE_C = {isa = PBXShellScriptBuildPhase; name = "BeforeCompile"; shellPath = /bin/sh; shellScript = "true"; };
		P_SRC = {isa = PBXSourcesBuildPhase; files = (B001,); };
		P_POST_C = {isa = PBXShellScriptBuildPhase; name = "BetweenCompileAndLink"; shellPath = /bin/sh; shellScript = "true"; };
		P_FW = {isa = PBXFrameworksBuildPhase; files = (); };
		P_PRE_R = {isa = PBXShellScriptBuildPhase; name = "BetweenLinkAndResources"; shellPath = /bin/sh; shellScript = "true"; };
		P_RES = {isa = PBXResourcesBuildPhase; files = (B002,); };
		P_POST_R = {isa = PBXShellScriptBuildPhase; name = "AfterResources"; shellPath = /bin/sh; shellScript = "true"; };
		C_DBG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = PhaseOrderApp;
				PRODUCT_BUNDLE_IDENTIFIER = com.example.phaseorder;
				IPHONEOS_DEPLOYMENT_TARGET = 18.0;
				GENERATE_INFOPLIST_FILE = YES;
			};
			name = Debug;
		};
		CL_T = {isa = XCConfigurationList; buildConfigurations = (C_DBG,); defaultConfigurationName = Debug; };
		CL_P = {isa = XCConfigurationList; buildConfigurations = (C_DBG,); defaultConfigurationName = Debug; };
		T001 = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_T;
			buildPhases = (P_PRE_C, P_SRC, P_POST_C, P_FW, P_PRE_R, P_RES, P_POST_R,);
			name = PhaseOrderApp;
			productName = PhaseOrderApp;
			productType = "com.apple.product-type.application";
		};
		PROJ = {
			isa = PBXProject;
			buildConfigurationList = CL_P;
			mainGroup = GROOT;
			targets = (T001,);
		};
	};
	rootObject = PROJ;
}
"#;
    let pbx_path = proj_dir.join("project.pbxproj");
    fs::write(&pbx_path, pbx).unwrap();

    let parsed = crate::pbxproj_build::PbxProject::parse_xcodeproj(&pbx_path, "Debug")
        .expect("parse pbxproj with PreResources and PostLink script phases");
    let t = &parsed.targets[0];
    assert_eq!(t.shell_script_phases.len(), 4);
    assert_eq!(t.shell_script_phases[0].name, "BeforeCompile");
    assert_eq!(
        t.shell_script_phases[0].stage,
        crate::pbxproj_build::PbxScriptStage::PreCompile
    );
    assert_eq!(t.shell_script_phases[1].name, "BetweenCompileAndLink");
    assert_eq!(
        t.shell_script_phases[1].stage,
        crate::pbxproj_build::PbxScriptStage::PostCompile
    );
    assert_eq!(t.shell_script_phases[2].name, "BetweenLinkAndResources");
    assert_eq!(
        t.shell_script_phases[2].stage,
        crate::pbxproj_build::PbxScriptStage::PreResources
    );
    assert_eq!(t.shell_script_phases[3].name, "AfterResources");
    assert_eq!(
        t.shell_script_phases[3].stage,
        crate::pbxproj_build::PbxScriptStage::PostLink
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn direct_macos_pre_resources_script_copies_generated_file_on_first_clean_build() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("PreResFirstBuild");
    let proj_dir = repo.join("PreResFirstBuild.xcodeproj");
    let work_dir = td.path().join("work");
    let cache_dir = td.path().join("cache");
    let order_log = td.path().join("phase_order.log");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(repo.join("Resources")).unwrap();
    fs::write(
        repo.join("Sources/Main.swift"),
        "@main struct PreResApp { static func main() {} }\n",
    )
    .unwrap();
    fs::write(repo.join("Resources/seed.txt"), "rev-one\n").unwrap();

    let pre_res_script = format!(
        r#"set -euo pipefail
val="$(tr -d '\r\n' < "$SRCROOT/Resources/seed.txt")"
printf 'pre_resources\n' >> "{order}"
printf '<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>BuildRev</key><string>%s</string></dict></plist>\n' "$val" > "$SRCROOT/Resources/GeneratedConfig.plist"
"#,
        order = order_log.display()
    );
    let post_res_script = format!(
        r#"set -euo pipefail
test -f "$CODESIGNING_FOLDER_PATH/GeneratedConfig.plist"
printf 'post_resources\n' >> "{order}"
"#,
        order = order_log.display()
    );
    let esc = |s: &str| {
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
    };

    let pbx = format!(
        r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{}};
	objectVersion = 56;
	objects = {{
		F001 = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Main.swift; sourceTree = "<group>"; }};
		F002 = {{isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = GeneratedConfig.plist; sourceTree = "<group>"; }};
		B001 = {{isa = PBXBuildFile; fileRef = F001; }};
		B002 = {{isa = PBXBuildFile; fileRef = F002; }};
		GSRC = {{isa = PBXGroup; children = (F001,); path = Sources; sourceTree = "<group>"; }};
		GRES = {{isa = PBXGroup; children = (F002,); path = Resources; sourceTree = "<group>"; }};
		GROOT = {{isa = PBXGroup; children = (GSRC, GRES,); sourceTree = "<group>"; }};
		P_SRC = {{isa = PBXSourcesBuildPhase; files = (B001,); }};
		P_FW = {{isa = PBXFrameworksBuildPhase; files = (); }};
		P_PRE_R = {{
			isa = PBXShellScriptBuildPhase;
			name = "GenerateResourceConfig";
			shellPath = /bin/sh;
			shellScript = "{pre_res}";
			inputPaths = ("$(SRCROOT)/Resources/seed.txt",);
			outputPaths = ("$(SRCROOT)/Resources/GeneratedConfig.plist",);
		}};
		P_RES = {{isa = PBXResourcesBuildPhase; files = (B002,); }};
		P_POST_R = {{
			isa = PBXShellScriptBuildPhase;
			name = "VerifyCopiedResource";
			shellPath = /bin/sh;
			shellScript = "{post_res}";
		}};
		C_DBG = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				PRODUCT_NAME = PreResFirstBuild;
				PRODUCT_BUNDLE_IDENTIFIER = com.example.preresfirst;
				IPHONEOS_DEPLOYMENT_TARGET = 18.0;
				GENERATE_INFOPLIST_FILE = YES;
			}};
			name = Debug;
		}};
		CL_T = {{isa = XCConfigurationList; buildConfigurations = (C_DBG,); defaultConfigurationName = Debug; }};
		CL_P = {{isa = XCConfigurationList; buildConfigurations = (C_DBG,); defaultConfigurationName = Debug; }};
		T001 = {{
			isa = PBXNativeTarget;
			buildConfigurationList = CL_T;
			buildPhases = (P_SRC, P_FW, P_PRE_R, P_RES, P_POST_R,);
			name = PreResFirstBuild;
			productName = PreResFirstBuild;
			productType = "com.apple.product-type.application";
		}};
		PROJ = {{
			isa = PBXProject;
			buildConfigurationList = CL_P;
			mainGroup = GROOT;
			targets = (T001,);
		}};
	}};
	rootObject = PROJ;
}}
"#,
        pre_res = esc(&pre_res_script),
        post_res = esc(&post_res_script),
    );
    fs::write(proj_dir.join("project.pbxproj"), pbx).unwrap();

    // GeneratedConfig.plist MUST NOT exist prior to the first clean build!
    assert!(!repo.join("Resources/GeneratedConfig.plist").exists());

    let mut opts = MacosDirectBuildOptions::new(&repo, &work_dir, &cache_dir);
    opts.platform = ApplePlatform::IosSimulator;
    opts.allow_run_scripts = true;

    let res1 = build_macos_direct(&opts)
        .expect("first clean direct build with PreResources script must succeed");
    let copied = res1.app_path.join("GeneratedConfig.plist");
    assert!(
        copied.is_file(),
        "PreResources generated file MUST be copied into .app on the FIRST clean build"
    );
    assert!(
        fs::read_to_string(&copied).unwrap().contains("rev-one"),
        "copied plist on first clean build must contain rev-one"
    );
    assert_eq!(
        fs::read_to_string(&order_log).unwrap(),
        "pre_resources\npost_resources\n",
        "PreResources must execute before Copy Bundle Resources and PostLink after"
    );

    // Updating the input must regenerate AND re-copy into `.app` on the very next build!
    fs::write(repo.join("Resources/seed.txt"), "rev-two\n").unwrap();
    let res2 = build_macos_direct(&opts)
        .expect("incremental direct build after PreResources input edit must succeed");
    assert!(
        fs::read_to_string(res2.app_path.join("GeneratedConfig.plist"))
            .unwrap()
            .contains("rev-two"),
        "incremental build must hash and copy the newly regenerated resource"
    );
}

#[test]
fn swift_spm_xcc_flags_forward_own_csettings_and_transitive_c_defines_in_order() {
    use crate::pbxproj_build::{PbxSourceFile, SourceLanguage};
    use crate::spm_graph::{FullSpmGraph, ResolvedSpmTarget, SpmTargetType};

    let make_target = |key: &str,
                       name: &str,
                       deps: Vec<&str>,
                       langs: Vec<SourceLanguage>,
                       c_flags: Vec<&str>,
                       swift_flags: Vec<&str>| {
        ResolvedSpmTarget {
            key: key.to_string(),
            package_identity: "pkg".into(),
            package_name: "Pkg".into(),
            package_root: PathBuf::from("/tmp/pkg"),
            name: name.to_string(),
            module_name: name.to_string(),
            target_type: SpmTargetType::Regular,
            target_dir: PathBuf::from(format!("/tmp/pkg/Sources/{name}")),
            public_headers_dir: None,
            sources: langs
                .into_iter()
                .enumerate()
                .map(|(i, language)| PbxSourceFile {
                    path: PathBuf::from(format!("/tmp/pkg/Sources/{name}/f{i}")),
                    language,
                    compiler_flags: Vec::new(),
                })
                .collect(),
            resources: Vec::new(),
            copy_resources: Vec::new(),
            core_data_models: Vec::new(),
            core_data_mapping_models: Vec::new(),
            dependency_keys: deps.into_iter().map(str::to_string).collect(),
            has_unrepresented_host_deps: false,
            plugin_usages: Vec::new(),
            swift_language_mode: "5".into(),
            deployment_target: None,
            package_access: true,
            swift_flags: swift_flags.into_iter().map(str::to_string).collect(),
            c_flags: c_flags.into_iter().map(str::to_string).collect(),
            cxx_flags: Vec::new(),
            c_language_standard: None,
            cxx_language_standard: None,
            linker_frameworks: Vec::new(),
            linker_libraries: Vec::new(),
            binary_xcframework_path: None,
            system_modulemap_path: None,
            header_search_dirs: Vec::new(),
        }
    };

    let mut graph = FullSpmGraph::default();
    let c_leaf = make_target(
        "pkg::SQLCipher",
        "SQLCipher",
        vec![],
        vec![SourceLanguage::C],
        vec![
            "-DSQLITE_HAS_CODEC",
            "-D",
            "SQLITE_ENABLE_FTS5=1",
            "-O2",
            "-std=c99",
        ],
        vec![],
    );
    let c_mid = make_target(
        "pkg::CSQLite",
        "CSQLite",
        vec!["pkg::SQLCipher"],
        vec![SourceLanguage::C],
        vec!["-DSQLITE_HAS_CODEC", "-DC_MID_DEF=2", "-Wall"],
        vec![],
    );
    let swift_top = make_target(
        "pkg::GRDB",
        "GRDB",
        vec!["pkg::CSQLite"],
        vec![SourceLanguage::Swift],
        vec![
            "-DSQLITE_HAS_CODEC",
            "-DGRDB_CUSTOM=1",
            "-I",
            "/tmp/pkg/extra_inc",
            "-isystem",
            "/tmp/pkg/sys_inc",
            "-o",
            "ignored.o",
            "-O2",
        ],
        vec!["-DSQLITE_HAS_CODEC"],
    );
    graph.targets.insert(c_leaf.key.clone(), c_leaf);
    graph.targets.insert(c_mid.key.clone(), c_mid);
    graph
        .targets
        .insert(swift_top.key.clone(), swift_top.clone());

    let flags = super::spm_target::collect_swift_spm_xcc_flags(&swift_top, &graph);
    assert_eq!(
        flags,
        vec![
            "-DSQLITE_HAS_CODEC",
            "-DSQLITE_ENABLE_FTS5=1",
            "-DC_MID_DEF=2",
            "-DGRDB_CUSTOM=1",
            "-I/tmp/pkg/extra_inc",
            "-isystem",
            "/tmp/pkg/sys_inc",
        ],
        "expected transitive C defines then own safe cSettings in order, deduplicated without driver flags"
    );

    // Mutating a transitive C dependency's `-D...` define must change the collected `-Xcc` flags
    // (which are hashed into the Swift SPM compile cache key for cache soundness).
    graph
        .targets
        .get_mut("pkg::SQLCipher")
        .unwrap()
        .c_flags
        .push("-DSQLITE_EXTRA_FLAG=3".into());
    let flags_mutated = super::spm_target::collect_swift_spm_xcc_flags(&swift_top, &graph);
    assert_ne!(
        flags, flags_mutated,
        "transitive C dep define change must invalidate Swift SPM -Xcc flags & cache key"
    );
    assert!(flags_mutated.contains(&"-DSQLITE_EXTRA_FLAG=3".to_string()));
}

#[test]
fn preflight_and_seeds_resolve_packageless_remote_spm_and_reject_unresolved_products() {
    let td = tempfile::tempdir().unwrap();

    // (a) Bug #3 (`firefox-ios/SampleComponentLibraryApp` / `../BrowserKit` repro):
    //     `../BrowserKit` escapes the subproject root and `ComponentLibrary` has `package = None`.
    let monorepo = td.path().join("firefox_like");
    let browser_kit = monorepo.join("BrowserKit");
    let subapp = monorepo.join("SampleComponentLibraryApp");
    let sub_xp = subapp.join("SampleComponentLibraryApp.xcodeproj");
    fs::create_dir_all(browser_kit.join("Sources/ComponentLibrary")).unwrap();
    fs::create_dir_all(&sub_xp).unwrap();
    fs::create_dir_all(subapp.join("Sources")).unwrap();
    fs::write(
        browser_kit.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "BrowserKit",
    products: [.library(name: "ComponentLibrary", targets: ["ComponentLibrary"])],
    targets: [.target(name: "ComponentLibrary")]
)
"#,
    )
    .unwrap();
    fs::write(
        browser_kit.join("Sources/ComponentLibrary/Lib.swift"),
        "public let ok = 1\n",
    )
    .unwrap();
    fs::write(
        subapp.join("Sources/Main.swift"),
        "@main struct SampleApp { static func main() {} }\n",
    )
    .unwrap();
    let sample_pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/Main.swift; sourceTree = "<group>"; };
		F002 = {isa = PBXFileReference; lastKnownFileType = wrapper; name = BrowserKit; path = ../BrowserKit; sourceTree = "<group>"; };
		B001 = {isa = PBXBuildFile; fileRef = F001; };
		PD01 = {isa = XCSwiftPackageProductDependency; productName = ComponentLibrary; };
		GRP = {isa = PBXGroup; children = (F001, F002,); sourceTree = "<group>"; };
		SRC = {isa = PBXSourcesBuildPhase; files = (B001,); };
		CFG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = SampleComponentLibraryApp;
				PRODUCT_BUNDLE_IDENTIFIER = org.mozilla.sample;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				GENERATE_INFOPLIST_FILE = YES;
			};
			name = Debug;
		};
		CL = {isa = XCConfigurationList; buildConfigurations = (CFG,); defaultConfigurationName = Debug; };
		TGT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL;
			buildPhases = (SRC,);
			name = SampleComponentLibraryApp;
			packageProductDependencies = (PD01,);
			productName = SampleComponentLibraryApp;
			productType = "com.apple.product-type.application";
		};
		PROJ = {isa = PBXProject; buildConfigurationList = CL; mainGroup = GRP; targets = (TGT,); };
	};
	rootObject = PROJ;
}
"#;
    fs::write(sub_xp.join("project.pbxproj"), sample_pbx).unwrap();

    match preflight_direct_macos_eligibility(
        &subapp,
        None,
        "SampleComponentLibraryApp",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    ) {
        DirectAutoPreflight::Fallback { reason } => {
            assert!(
                reason.contains("ComponentLibrary"),
                "expected fallback reason naming unresolved product 'ComponentLibrary', got: {reason}"
            );
        }
        other => panic!("unresolved package-less product must fall back, got: {other:?}"),
    }

    // (b) Bug #2 (`swiftfin` / `MediaAccessibilityKit` repro):
    //     Target has package-less `XCSwiftPackageProductDependency` while project declares
    //     `XCRemoteSwiftPackageReference` for `MediaAccessibilityKit` (plus an unused remote ref).
    let swiftfin = td.path().join("swiftfin_like");
    let sf_xp = swiftfin.join("Swiftfin.xcodeproj");
    fs::create_dir_all(&sf_xp).unwrap();
    fs::create_dir_all(swiftfin.join("Sources")).unwrap();
    fs::write(
        swiftfin.join("Sources/Main.swift"),
        "@main struct SwiftfinApp { static func main() {} }\n",
    )
    .unwrap();
    let sf_pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/Main.swift; sourceTree = "<group>"; };
		B001 = {isa = PBXBuildFile; fileRef = F001; };
		REM1 = {
			isa = XCRemoteSwiftPackageReference;
			repositoryURL = "https://github.com/LePips/MediaAccessibilityKit";
			requirement = { kind = exactVersion; version = 0.4.0; };
		};
		REM2 = {
			isa = XCRemoteSwiftPackageReference;
			repositoryURL = "https://github.com/example/UnusedTvOSOnlyPkg.git";
			requirement = { kind = exactVersion; version = 1.0.0; };
		};
		PD01 = {isa = XCSwiftPackageProductDependency; productName = MediaAccessibilityKit; };
		GRP = {isa = PBXGroup; children = (F001,); sourceTree = "<group>"; };
		SRC = {isa = PBXSourcesBuildPhase; files = (B001,); };
		CFG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = Swiftfin;
				PRODUCT_BUNDLE_IDENTIFIER = org.jellyfin.swiftfin;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				GENERATE_INFOPLIST_FILE = YES;
			};
			name = Debug;
		};
		CL = {isa = XCConfigurationList; buildConfigurations = (CFG,); defaultConfigurationName = Debug; };
		TGT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL;
			buildPhases = (SRC,);
			name = "Swiftfin iOS";
			packageProductDependencies = (PD01,);
			productName = Swiftfin;
			productType = "com.apple.product-type.application";
		};
		PROJ = {
			isa = PBXProject;
			buildConfigurationList = CL;
			mainGroup = GRP;
			packageReferences = (REM1, REM2,);
			targets = (TGT,);
		};
	};
	rootObject = PROJ;
}
"#;
    let sf_pbx_path = sf_xp.join("project.pbxproj");
    fs::write(&sf_pbx_path, sf_pbx).unwrap();

    // Without pre-seeded SourcePackages -> must report NeedsRemoteSpmResolve (with legacy fallback_reason).
    let unseeded_verdict = preflight_direct_macos_eligibility(
        &swiftfin,
        None,
        "Swiftfin iOS",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    match &unseeded_verdict {
        DirectAutoPreflight::NeedsRemoteSpmResolve {
            project_kind,
            missing_identities,
        } => {
            assert_eq!(*project_kind, LinuxProjectKind::XcodeProj);
            assert!(
                missing_identities
                    .iter()
                    .any(|id| id.eq_ignore_ascii_case("mediaaccessibilitykit")),
                "expected mediaaccessibilitykit in missing_identities, got: {missing_identities:?}"
            );
        }
        other => panic!("un-seeded package-less remote product must report NeedsRemoteSpmResolve, got: {other:?}"),
    }
    let unseeded_reason = unseeded_verdict
        .fallback_reason()
        .expect("NeedsRemoteSpmResolve must provide legacy fallback_reason");
    assert!(
        unseeded_reason.contains("SourcePackages"),
        "expected SourcePackages in fallback_reason, got: {unseeded_reason}"
    );

    // Pre-seed `SourcePackages/checkouts/MediaAccessibilityKit` -> Eligible AND `collect_app_spm_seeds`
    // seeds `proj.remote_spm_packages`!
    let sp_dir = td.path().join("SourcePackages");
    let mak_dir = sp_dir.join("checkouts/MediaAccessibilityKit");
    fs::create_dir_all(mak_dir.join("Sources/MediaAccessibilityKit")).unwrap();
    fs::write(
        mak_dir.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "MediaAccessibilityKit",
    products: [.library(name: "MediaAccessibilityKit", targets: ["MediaAccessibilityKit"])],
    targets: [.target(name: "MediaAccessibilityKit")]
)
"#,
    )
    .unwrap();
    fs::write(
        mak_dir.join("Sources/MediaAccessibilityKit/MAK.swift"),
        "public let makVersion: Int32 = 4\n",
    )
    .unwrap();

    assert_eq!(
        preflight_direct_macos_eligibility(
            &swiftfin,
            None,
            "Swiftfin iOS",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            std::slice::from_ref(&sp_dir),
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        },
        "pre-seeded package-less remote product must be Eligible"
    );

    let parsed = PbxProject::parse_xcodeproj(&sf_pbx_path, "Debug").unwrap();
    let app_t = parsed
        .select_application_target(Some("Swiftfin iOS"))
        .unwrap();
    let order = parsed.topological_build_order(&app_t.id).unwrap();
    let seeds = crate::spm_graph::collect_pbx_spm_seeds(&parsed, &order);
    let remotes = seeds.remotes;
    let products = seeds.products;
    assert!(
        remotes.contains(&"mediaaccessibilitykit".to_string()),
        "package-less XCSwiftPackageProductDependency must seed remote_spm_packages, got: {remotes:?}"
    );
    assert!(
        products
            .iter()
            .any(|(hint, name)| hint.is_none() && name == "MediaAccessibilityKit"),
        "expected unscoped product entry for MediaAccessibilityKit, got: {products:?}"
    );
}

#[test]
fn module_cache_cold_check_and_hot_frontend_flags_align_with_swift_compile() {
    let td = tempfile::tempdir().unwrap();
    let mc = td.path().join("module-cache");
    fs::create_dir_all(&mc).unwrap();

    // Empty cache is cold, and remains cold even if only `Session.modulevalidation` was written.
    assert!(super::app_build::is_module_cache_cold(&mc));
    let session = mc.join("Session.modulevalidation");
    fs::write(&session, b"").unwrap();
    assert!(
        super::app_build::is_module_cache_cold(&mc),
        "Session.modulevalidation alone must not mark module cache warm"
    );
    fs::create_dir_all(mc.join("14QVJH0XWBAWG")).unwrap();
    assert!(
        !super::app_build::is_module_cache_cold(&mc),
        "module cache with a PCM hash subdirectory must report warm"
    );

    let src_root = td.path().join("repo");
    let inc_dir = td.path().join("work/swift-inc");
    fs::create_dir_all(&src_root).unwrap();
    fs::create_dir_all(inc_dir.join(".src")).unwrap();

    let idx = DirectHotIndex {
        version: 2,
        source_root: src_root.clone(),
        developer_dir: PathBuf::from("/Applications/Xcode.app/Contents/Developer"),
        sdk_path: PathBuf::from("/sdk/iPhoneSimulator.sdk"),
        sdk_version: "27.1".into(),
        default_platform: "ios-simulator".into(),
        shared_module_cache: mc.clone(),
        targets: Vec::new(),
        ..DirectHotIndex::default()
    };
    let entry = DirectHotTargetEntry {
        target_name: "Demo".into(),
        module_name: "Demo".into(),
        triple: "arm64-apple-ios17.0-simulator".into(),
        platform: "ios-simulator".into(),
        min_os: "17.0".into(),
        base_flags: vec![
            "-target".into(),
            "arm64-apple-ios17.0-simulator".into(),
            "-sdk".into(),
            "/sdk/iPhoneSimulator.sdk".into(),
            "-module-name".into(),
            "Demo".into(),
            "-Onone".into(),
            "-g".into(),
            "-swift-version".into(),
            "5".into(),
        ],
        inc_dir: Some(inc_dir.clone()),
        header_and_bridge_args: vec![
            "-I".into(),
            "../.wt/Include".into(),
            "-Xcc".into(),
            "-I../.wt/Include".into(),
        ],
        ..DirectHotTargetEntry::default()
    };

    let (fe_args, comp_cwd) = super::hot::build_hot_frontend_common_args(
        &entry,
        &idx,
        &idx.developer_dir,
        ApplePlatform::IosSimulator,
        "27.1",
        None,
    )
    .unwrap();
    assert_eq!(
        comp_cwd,
        inc_dir.join(".src"),
        "hot frontend must match swift_compile's inc_dir/.src cwd for ../.wt header args"
    );
    assert!(fe_args.contains(&"-dwarf-version=5".to_string()));
    assert!(fe_args.contains(&"-validate-clang-modules-once".to_string()));
    assert!(!fe_args
        .iter()
        .any(|a| a == "-file-prefix-map" || a == "-debug-prefix-map"));

    // Without `-g` in `base_flags`, hot frontend must also omit `-dwarf-version=5`.
    let mut no_dbg = entry;
    no_dbg.base_flags.retain(|f| f != "-g");
    let (fe_no_dbg, _) = super::hot::build_hot_frontend_common_args(
        &no_dbg,
        &idx,
        &idx.developer_dir,
        ApplePlatform::IosSimulator,
        "27.1",
        None,
    )
    .unwrap();
    assert!(!fe_no_dbg.iter().any(|a| a.starts_with("-dwarf-version")));
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn direct_macos_swift_spm_target_forwards_csettings_and_transitive_c_defines() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("SpmCSettingsApp");
    let xp = repo.join("SpmCSettingsApp.xcodeproj");
    let pkg = repo.join("Packages/CodecKit");
    fs::create_dir_all(&xp).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(pkg.join("Sources/CTrans/include")).unwrap();
    fs::create_dir_all(pkg.join("Sources/CFoo/include")).unwrap();
    fs::create_dir_all(pkg.join("Sources/FooSwift")).unwrap();

    // Transitive C target defines `TRANS_HAS_CODEC` in its own cSettings;
    // Direct C target `CFoo` guards `foo_codec_fn` under `FOO_HAS_CODEC` defined by the Swift target's cSettings.
    fs::write(
        pkg.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "CodecKit",
    products: [
        .library(name: "FooSwift", targets: ["FooSwift"]),
    ],
    targets: [
        .target(
            name: "CTrans",
            cSettings: [
                .define("TRANS_HAS_CODEC"),
            ],
            cxxSettings: [
                .define("TRANS_FROM_CXX"),
            ]
        ),
        .target(
            name: "CFoo",
            dependencies: ["CTrans"],
            cSettings: [
                .define("FOO_HAS_CODEC"),
            ]
        ),
        .target(
            name: "FooSwift",
            dependencies: ["CFoo"],
            cSettings: [
                .define("FOO_HAS_CODEC"),
            ],
            swiftSettings: [
                .define("FOO_HAS_CODEC"),
            ]
        ),
    ]
)
"#,
    )
    .unwrap();

    fs::write(
        pkg.join("Sources/CTrans/include/ctrans.h"),
        "#pragma once\n#ifdef TRANS_HAS_CODEC\nint trans_codec_fn(void);\n#endif\n",
    )
    .unwrap();
    fs::write(
        pkg.join("Sources/CTrans/ctrans.c"),
        "#include \"ctrans.h\"\n#ifdef TRANS_HAS_CODEC\nint trans_codec_fn(void) { return 7; }\n#endif\n",
    )
    .unwrap();
    // Xcode 27.2 (27B52) shares both typed defines across all four languages.
    for ext in ["c", "m", "cpp", "mm"] {
        fs::write(
            pkg.join(format!("Sources/CTrans/check_{ext}.{ext}")),
            "#if !defined(TRANS_HAS_CODEC) || !defined(TRANS_FROM_CXX)\n#error Missing SwiftPM define\n#endif\n",
        )
        .unwrap();
    }
    fs::write(
        pkg.join("Sources/CFoo/include/cfoo.h"),
        "#pragma once\n#ifdef FOO_HAS_CODEC\nint foo_codec_fn(void);\n#endif\n",
    )
    .unwrap();
    fs::write(
        pkg.join("Sources/CFoo/cfoo.c"),
        "#include \"cfoo.h\"\n#ifdef FOO_HAS_CODEC\nint foo_codec_fn(void) { return 35; }\n#endif\n",
    )
    .unwrap();
    fs::write(
        pkg.join("Sources/FooSwift/FooSwift.swift"),
        r#"import CFoo
import CTrans

public func combinedCodecValue() -> Int32 {
    #if FOO_HAS_CODEC
    return foo_codec_fn() + trans_codec_fn()
    #else
    return 0
    #endif
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("Sources/Main.swift"),
        r#"import FooSwift

@main
struct SpmCSettingsMain {
    static func main() {
        _ = combinedCodecValue()
    }
}
"#,
    )
    .unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/Main.swift; sourceTree = "<group>"; };
		B001 = {isa = PBXBuildFile; fileRef = F001; };
		LPKG = {isa = XCLocalSwiftPackageReference; relativePath = Packages/CodecKit; };
		PD01 = {isa = XCSwiftPackageProductDependency; package = LPKG; productName = FooSwift; };
		GRP = {isa = PBXGroup; children = (F001,); sourceTree = "<group>"; };
		SRC = {isa = PBXSourcesBuildPhase; files = (B001,); };
		CFG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = SpmCSettingsApp;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.spmcsettings;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SWIFT_VERSION = 5.0;
				GENERATE_INFOPLIST_FILE = YES;
			};
			name = Debug;
		};
		CL = {isa = XCConfigurationList; buildConfigurations = (CFG,); defaultConfigurationName = Debug; };
		TGT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL;
			buildPhases = (SRC,);
			name = SpmCSettingsApp;
			packageProductDependencies = (PD01,);
			productName = SpmCSettingsApp;
			productType = "com.apple.product-type.application";
		};
		PROJ = {
			isa = PBXProject;
			buildConfigurationList = CL;
			mainGroup = GRP;
			packageReferences = (LPKG,);
			targets = (TGT,);
		};
	};
	rootObject = PROJ;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();

    let mut opts =
        MacosDirectBuildOptions::new(&repo, td.path().join("work"), td.path().join("cache"));
    opts.platform = ApplePlatform::IosSimulator;
    let res = build_macos_direct(&opts).expect(
        "Swift SPM target with cSettings + transitive C defines must compile and link cleanly",
    );
    assert_eq!(res.engine, "direct");
    assert!(res.app_path.join("SpmCSettingsApp").is_file());
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn direct_macos_build_and_hot_share_single_clang_pcm_bucket() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("SingleBucketHotApp");
    let work_dir = td.path().join("work");
    let cache_dir = td.path().join("cache");
    fs::create_dir_all(repo.join("Sources")).unwrap();

    fs::write(
        repo.join("Sources/App.swift"),
        r#"import Darwin

public func hotProbeValue() -> Int32 {
    Int32(getpid()) & 0x7f
}

@main
struct SingleBucketMain {
    static func main() {
        _ = hotProbeValue()
    }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("project.yml"),
        r#"name: SingleBucketHotApp
targets:
  SingleBucketHotApp:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources:
      - Sources
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.singlebuckethot
        SWIFT_VERSION: "5.0"
"#,
    )
    .unwrap();

    let mut opts = MacosDirectBuildOptions::new(&repo, &work_dir, &cache_dir);
    opts.platform = ApplePlatform::IosSimulator;
    let built = build_macos_direct(&opts).expect("initial direct iOS Simulator build must succeed");
    assert_eq!(built.engine, "direct");

    // The implicit Clang module cache lives under the CAS root (shared by worktrees), and the
    // build records it in `hot-index.json`, which `build_direct_hot_dylib` compiles against.
    let mc_dir = resolve_build_module_cache_dir(&cache_dir, None, true, "module-cache");
    let hot_index: DirectHotIndex =
        serde_json::from_slice(&fs::read(work_dir.join("hot-index.json")).unwrap()).unwrap();
    assert_eq!(
        hot_index.shared_module_cache, mc_dir,
        "hot must compile against the module cache the build populated"
    );
    let count_pcm_buckets = || -> Vec<String> {
        let mut dirs: Vec<String> = fs::read_dir(&mc_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.path().is_dir())
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        dirs.sort();
        dirs
    };
    let buckets_after_build = count_pcm_buckets();
    assert_eq!(
        buckets_after_build.len(),
        1,
        "build must populate exactly 1 Clang PCM hash bucket, got: {buckets_after_build:?}"
    );

    // Edit Swift source body and run `build_direct_hot_dylib`.
    fs::write(
        repo.join("Sources/App.swift"),
        r#"import Darwin

public func hotProbeValue() -> Int32 {
    (Int32(getpid()) & 0x7f) + 1
}

@main
struct SingleBucketMain {
    static func main() {
        _ = hotProbeValue()
    }
}
"#,
    )
    .unwrap();
    let hot = build_direct_hot_dylib(&DirectHotPatchOptions {
        run: Default::default(),
        work_dir: work_dir.clone(),
        file_path: repo.join("Sources/App.swift"),
        scheme_or_target: None,
        platform: Some("ios-simulator".into()),
        out_dylib: None,
        developer_dir: None,
        team_id: String::new(),
        signing_material: SigningMaterial::AdHoc,
    })
    .expect("xcloom hot patch must succeed");
    assert!(!hot.requires_full_rebuild);
    assert!(hot.dylib_path.is_file());

    let buckets_after_hot = count_pcm_buckets();
    assert_eq!(
        buckets_after_hot, buckets_after_build,
        "xcloom hot must reuse the EXACT same single Clang PCM hash bucket as build (no 2nd bucket!): build={buckets_after_build:?} hot={buckets_after_hot:?}"
    );
    assert!(
        hot.compile_ms < 1000,
        "warm PCM hot compile must stay sub-second, got {}ms",
        hot.compile_ms
    );
}

/// Processes whose command line mentions `needle` (the test's temp dir), excluding `pgrep`.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn pids_mentioning(needle: &Path) -> Vec<String> {
    let out = Command::new("/usr/bin/pgrep")
        .arg("-f")
        .arg(needle)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .map(str::to_string)
        .collect()
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn cancel_now(_stage: &str, cancel: &xcloom_core::process_guard::CancelToken) {
    cancel.cancel();
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
static SAW_LIVE_SWIFT_FRONTEND: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Cancel once the compile child is running, so the kill lands on a live `swift-frontend`.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn cancel_once_child_runs(stage: &str, cancel: &xcloom_core::process_guard::CancelToken) {
    if stage != "compile" {
        // The compile finished before the watcher saw it: stop here so the run still fails;
        // the test then reports that no live child was killed.
        cancel.cancel();
        return;
    }
    let cancel = cancel.clone();
    let me = std::process::id().to_string();
    std::thread::spawn(move || {
        let give_up = std::time::Instant::now() + Duration::from_secs(20);
        while std::time::Instant::now() < give_up {
            let out = Command::new("/usr/bin/pgrep")
                .args(["-P", &me, "-x", "swift-frontend"])
                .output()
                .unwrap();
            if !out.stdout.is_empty() {
                SAW_LIVE_SWIFT_FRONTEND.store(true, std::sync::atomic::Ordering::SeqCst);
                break;
            }
        }
        cancel.cancel();
    });
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn cancel_at_link(stage: &str, cancel: &xcloom_core::process_guard::CancelToken) {
    if stage == "link" {
        cancel.cancel();
    }
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn cancel_at_sign(stage: &str, cancel: &xcloom_core::process_guard::CancelToken) {
    if stage == "sign" {
        cancel.cancel();
    }
}

/// The source of `CancelHotApp/Sources/App.swift` with a varying constant.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn cancel_hot_app_src(n: i32) -> String {
    format!(
        "import Darwin\n\npublic func hotProbeValue() -> Int32 {{\n    (Int32(getpid()) & 0x7f) + {n}\n}}\n\n@main\nstruct CancelHotMain {{\n    static func main() {{\n        _ = hotProbeValue()\n    }}\n}}\n"
    )
}

/// Build a one-file iOS Simulator app with the direct engine; returns (repo, work, cache).
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
fn build_cancel_hot_app(root: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let repo = root.join("CancelHotApp");
    let work_dir = root.join("work");
    let cache_dir = root.join("cache");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(repo.join("Sources/App.swift"), cancel_hot_app_src(0)).unwrap();
    fs::write(
        repo.join("project.yml"),
        "name: CancelHotApp\ntargets:\n  CancelHotApp:\n    type: application\n    platform: iOS\n    deploymentTarget: \"17.0\"\n    sources:\n      - Sources\n    settings:\n      base:\n        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.cancelhot\n        SWIFT_VERSION: \"5.0\"\n",
    )
    .unwrap();
    let mut opts = MacosDirectBuildOptions::new(&repo, &work_dir, &cache_dir);
    opts.platform = ApplePlatform::IosSimulator;
    build_macos_direct(&opts).expect("initial direct iOS Simulator build must succeed");
    (repo, work_dir, cache_dir)
}

/// A hot patch canceled while `swift-frontend` runs, before the link, or before signing leaves
/// no child behind and no trace in `hot-index.json` or the published dylibs: the next patch is
/// byte-identical to one built from the clean state.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn hot_patch_canceled_at_each_stage_leaves_the_next_patch_identical_to_a_clean_one() {
    let td = tempfile::tempdir().unwrap();
    let (repo, work_dir, cache_dir) = build_cancel_hot_app(td.path());
    fs::write(repo.join("Sources/App.swift"), cancel_hot_app_src(1)).unwrap();

    let index_path = work_dir.join("hot-index.json");
    let index_before = fs::read(&index_path).unwrap();
    let hot_opts =
        |hook: Option<fn(&str, &xcloom_core::process_guard::CancelToken)>| DirectHotPatchOptions {
            run: HotRunControl {
                cancel: Some(xcloom_core::process_guard::CancelToken::new()),
                on_stage: hook,
                ..Default::default()
            },
            work_dir: work_dir.clone(),
            file_path: repo.join("Sources/App.swift"),
            scheme_or_target: None,
            platform: Some("ios-simulator".into()),
            out_dylib: None,
            developer_dir: None,
            team_id: String::new(),
            signing_material: SigningMaterial::AdHoc,
        };
    // Every path under the work and cache dirs: a canceled run must not leave a file behind.
    let tree = || -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![work_dir.clone(), cache_dir.clone()];
        while let Some(dir) = stack.pop() {
            for e in fs::read_dir(&dir).into_iter().flatten().flatten() {
                let p = e.path();
                if e.file_type().is_ok_and(|t| t.is_dir()) {
                    stack.push(p.clone());
                }
                out.push(p);
            }
        }
        out.sort();
        out
    };
    // The patch hash covers object bytes that embed a per-run id, so two clean runs differ in
    // `patch_sha12`; compare everything else.
    let stable = |r: &DirectHotPatchResult| {
        let mut v = serde_json::to_value(r).unwrap();
        let obj = v.as_object_mut().unwrap();
        for k in [
            "patch_sha12",
            "install_name",
            "dylib_path",
            "dylib_bytes",
            "compile_ms",
            "link_ms",
            "sign_ms",
            "total_ms",
            "total_seconds",
        ] {
            obj.remove(k);
        }
        v
    };

    // Reference: one patch from the clean state, then put the state back.
    let clean = build_direct_hot_dylib(&hot_opts(None)).expect("clean hot patch");
    let clean_index = fs::read(&index_path).unwrap();
    fs::remove_file(&clean.dylib_path).unwrap();
    fs::write(&index_path, &index_before).unwrap();
    let tree_before = tree();

    for (stage, hook) in [
        (
            "compile (child running)",
            cancel_once_child_runs as fn(&str, &_),
        ),
        ("before the first spawn", cancel_now as fn(&str, &_)),
        ("before link", cancel_at_link as fn(&str, &_)),
        ("before signing", cancel_at_sign as fn(&str, &_)),
    ] {
        let err = build_direct_hot_dylib(&hot_opts(Some(hook)))
            .expect_err(&format!("canceled {stage} must fail"));
        assert!(
            xcloom_core::process_guard::Canceled::find(&err).is_some(),
            "{stage}: expected a cancellation, got {err:#}"
        );
        assert_eq!(fs::read(&index_path).unwrap(), index_before, "{stage}");
        assert_eq!(tree(), tree_before, "{stage}: leftovers");
        let give_up = std::time::Instant::now() + Duration::from_secs(5);
        while !pids_mentioning(td.path()).is_empty() && std::time::Instant::now() < give_up {
            std::thread::yield_now();
        }
        assert_eq!(pids_mentioning(td.path()), Vec::<String>::new(), "{stage}");
    }
    assert!(
        SAW_LIVE_SWIFT_FRONTEND.load(std::sync::atomic::Ordering::SeqCst),
        "the first case must kill a running swift-frontend"
    );

    let next = build_direct_hot_dylib(&hot_opts(None)).expect("hot patch after cancels");
    assert_eq!(stable(&next), stable(&clean));
    assert_eq!(fs::read(&index_path).unwrap(), clean_index);
    let mut expected_tree = tree_before;
    expected_tree.push(
        work_dir
            .join("hot")
            .join(next.dylib_path.file_name().unwrap()),
    );
    expected_tree.sort();
    assert_eq!(tree(), expected_tree);
}

/// With `defer_index_additions`, a new Swift file stays out of `hot-index.json` until the caller
/// commits it, so a patch that never reaches the device does not hide the file from the next one.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn deferred_index_additions_keep_a_new_file_in_every_patch_until_committed() {
    let td = tempfile::tempdir().unwrap();
    let (repo, work_dir, _cache) = build_cancel_hot_app(td.path());
    fs::write(
        repo.join("Sources/NewView.swift"),
        "public func newViewValue() -> Int { 41 }\n",
    )
    .unwrap();
    fs::write(repo.join("Sources/App.swift"), cancel_hot_app_src(2)).unwrap();
    let index_path = work_dir.join("hot-index.json");
    let index_before = fs::read(&index_path).unwrap();
    let patch = |defer: bool| {
        build_direct_hot_dylib(&DirectHotPatchOptions {
            run: HotRunControl {
                defer_index_additions: defer,
                ..Default::default()
            },
            work_dir: work_dir.clone(),
            file_path: PathBuf::new(),
            scheme_or_target: None,
            platform: Some("ios-simulator".into()),
            out_dylib: None,
            developer_dir: None,
            team_id: String::new(),
            signing_material: SigningMaterial::AdHoc,
        })
        .expect("hot patch")
    };
    let compiled_new_view = |r: &DirectHotPatchResult| {
        r.compiled_files
            .iter()
            .any(|f| f.file_name().is_some_and(|n| n == "NewView.swift"))
    };

    // Not committed: the index is untouched and the next patch compiles NewView again.
    for _ in 0..2 {
        let r = patch(true);
        assert!(compiled_new_view(&r), "{:?}", r.compiled_files);
        assert_eq!(r.pending_index_additions.len(), 1);
        assert_eq!(r.pending_index_additions[0].rel, "Sources/NewView.swift");
        assert_eq!(fs::read(&index_path).unwrap(), index_before);
    }
    // Committed: NewView is part of the baseline and later patches leave it out.
    let r = patch(true);
    commit_hot_index_additions(&work_dir, &r.pending_index_additions).unwrap();
    let after = patch(true);
    assert!(!compiled_new_view(&after), "{:?}", after.compiled_files);
    assert!(after.pending_index_additions.is_empty());
    // Without deferral the file is recorded at once (the behaviour other callers keep).
    fs::write(
        repo.join("Sources/Other.swift"),
        "public func otherValue() -> Int { 7 }\n",
    )
    .unwrap();
    let eager = patch(false);
    assert!(eager.pending_index_additions.is_empty());
    assert!(fs::read_to_string(&index_path)
        .unwrap()
        .contains("Sources/Other.swift"));
}

/// With `keep_objects` a patch's `.o` files outlive the link (the dylib's debug map points at
/// them) and are listed in the result; without it none is left behind.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn kept_patch_objects_outlive_the_link_and_are_listed() {
    let td = tempfile::tempdir().unwrap();
    let (repo, work_dir, _cache) = build_cancel_hot_app(td.path());
    let patch = |keep: bool, n: i32| {
        fs::write(repo.join("Sources/App.swift"), cancel_hot_app_src(n)).unwrap();
        build_direct_hot_dylib(&DirectHotPatchOptions {
            run: HotRunControl {
                keep_objects: keep,
                ..Default::default()
            },
            work_dir: work_dir.clone(),
            file_path: repo.join("Sources/App.swift"),
            scheme_or_target: None,
            platform: Some("ios-simulator".into()),
            out_dylib: None,
            developer_dir: None,
            team_id: String::new(),
            signing_material: SigningMaterial::AdHoc,
        })
        .expect("hot patch")
    };
    // Patch objects in `hot/`; the cached rebind constructor object is not one of them.
    let patch_objects = || {
        let mut v: Vec<PathBuf> = fs::read_dir(work_dir.join("hot"))
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.extension().is_some_and(|e| e == "o")
                    && !p
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .starts_with("xcloom_hot_rebind_")
            })
            .collect();
        v.sort();
        v
    };

    let plain = patch(false, 2);
    assert!(plain.object_paths.is_empty());
    assert!(patch_objects().is_empty());

    let kept = patch(true, 3);
    assert!(!kept.object_paths.is_empty());
    // The work dir may be reached through a symlink (`/var` -> `/private/var`).
    let canonical = |paths: Vec<PathBuf>| {
        let mut v: Vec<PathBuf> = paths.iter().map(|p| fs::canonicalize(p).unwrap()).collect();
        v.sort();
        v
    };
    assert_eq!(
        canonical(patch_objects()),
        canonical(kept.object_paths.clone())
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn direct_macos_prewarm_build_and_hot_swiftui_share_single_pcm_bucket_oracle() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("SwiftUIHotBucketApp");
    let work_dir = td.path().join("work");
    let cache_dir = td.path().join("cache");
    fs::create_dir_all(repo.join("Sources")).unwrap();

    fs::write(
        repo.join("Sources/Main.swift"),
        r#"import SwiftUI

@main
struct SwiftUIHotBucketApp: App {
    var body: some Scene {
        WindowGroup {
            GreetingView()
        }
    }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("Sources/GreetingView.swift"),
        r#"import SwiftUI

struct GreetingView: View {
    var body: some View {
        Text("Hello v1")
    }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("project.yml"),
        r#"name: SwiftUIHotBucketApp
targets:
  SwiftUIHotBucketApp:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources:
      - Sources
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.swiftuihotbucket
        SWIFT_VERSION: "5.0"
"#,
    )
    .unwrap();

    let mut opts = MacosDirectBuildOptions::new(&repo, &work_dir, &cache_dir);
    opts.platform = ApplePlatform::IosSimulator;
    let built = build_macos_direct(&opts).expect("cold SwiftUI build with prewarm must succeed");
    assert_eq!(built.engine, "direct");

    // Prewarm, build, and hot share the module cache recorded in `hot-index.json`.
    let mc_dir = resolve_build_module_cache_dir(&cache_dir, None, true, "module-cache");
    let hot_index: DirectHotIndex =
        serde_json::from_slice(&fs::read(work_dir.join("hot-index.json")).unwrap()).unwrap();
    assert_eq!(
        hot_index.shared_module_cache, mc_dir,
        "hot must compile against the module cache the build populated"
    );
    let list_buckets = || -> Vec<String> {
        let mut dirs: Vec<String> = fs::read_dir(&mc_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.path().is_dir())
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        dirs.sort();
        dirs
    };
    let after_build = list_buckets();
    assert_eq!(
        after_build.len(),
        1,
        "prewarm + build must share exactly 1 Clang PCM hash bucket, got: {after_build:?}"
    );

    fs::write(
        repo.join("Sources/GreetingView.swift"),
        r#"import SwiftUI

struct GreetingView: View {
    var body: some View {
        Text("Hello v2")
    }
}
"#,
    )
    .unwrap();
    let hot = build_direct_hot_dylib(&DirectHotPatchOptions {
        run: Default::default(),
        work_dir: work_dir.clone(),
        file_path: repo.join("Sources/GreetingView.swift"),
        scheme_or_target: None,
        platform: Some("ios-simulator".into()),
        out_dylib: None,
        developer_dir: None,
        team_id: String::new(),
        signing_material: SigningMaterial::AdHoc,
    })
    .expect("SwiftUI hot patch must succeed");
    assert!(!hot.requires_full_rebuild);
    assert!(hot.dylib_path.is_file());
    let after_hot = list_buckets();
    assert_eq!(
        after_hot, after_build,
        "SwiftUI hot patch must hit the EXACT same single Clang PCM bucket: build={after_build:?} hot={after_hot:?}"
    );
    assert!(
        hot.compile_ms < 1000,
        "warm SwiftUI hot compile must be sub-second, got {}ms",
        hot.compile_ms
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn direct_macos_packageless_remote_spm_product_builds_from_preseeded_checkout_oracle() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("PackagelessRemoteApp");
    let xp = repo.join("PackagelessRemoteApp.xcodeproj");
    let sp_dir = td.path().join("SourcePackages");
    let mak_dir = sp_dir.join("checkouts/MediaAccessibilityKit");
    fs::create_dir_all(&xp).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(mak_dir.join("Sources/MediaAccessibilityKit")).unwrap();

    fs::write(
        mak_dir.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(
    name: "MediaAccessibilityKit",
    products: [.library(name: "MediaAccessibilityKit", targets: ["MediaAccessibilityKit"])],
    targets: [.target(name: "MediaAccessibilityKit")]
)
"#,
    )
    .unwrap();
    fs::write(
        mak_dir.join("Sources/MediaAccessibilityKit/CaptionStyle.swift"),
        "public func captionStyleId() -> Int32 { 42 }\n",
    )
    .unwrap();
    fs::write(
        repo.join("Sources/Main.swift"),
        r#"import MediaAccessibilityKit

@main
struct PackagelessRemoteMain {
    static func main() {
        _ = captionStyleId()
    }
}
"#,
    )
    .unwrap();
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/Main.swift; sourceTree = "<group>"; };
		B001 = {isa = PBXBuildFile; fileRef = F001; };
		REM1 = {
			isa = XCRemoteSwiftPackageReference;
			repositoryURL = "https://github.com/LePips/MediaAccessibilityKit";
			requirement = { kind = exactVersion; version = 0.4.0; };
		};
		PD01 = {isa = XCSwiftPackageProductDependency; productName = MediaAccessibilityKit; };
		GRP = {isa = PBXGroup; children = (F001,); sourceTree = "<group>"; };
		SRC = {isa = PBXSourcesBuildPhase; files = (B001,); };
		CFG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = PackagelessRemoteApp;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.packagelessremote;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SWIFT_VERSION = 5.0;
				GENERATE_INFOPLIST_FILE = YES;
			};
			name = Debug;
		};
		CL = {isa = XCConfigurationList; buildConfigurations = (CFG,); defaultConfigurationName = Debug; };
		TGT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL;
			buildPhases = (SRC,);
			name = PackagelessRemoteApp;
			packageProductDependencies = (PD01,);
			productName = PackagelessRemoteApp;
			productType = "com.apple.product-type.application";
		};
		PROJ = {
			isa = PBXProject;
			buildConfigurationList = CL;
			mainGroup = GRP;
			packageReferences = (REM1,);
			targets = (TGT,);
		};
	};
	rootObject = PROJ;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();

    let mut opts =
        MacosDirectBuildOptions::new(&repo, td.path().join("work"), td.path().join("cache"));
    opts.platform = ApplePlatform::IosSimulator;
    opts.cloned_source_packages_dirs = vec![sp_dir];
    let res = build_macos_direct(&opts).expect(
        "package-less remote XCSwiftPackageProductDependency must resolve and build cleanly",
    );
    assert_eq!(res.engine, "direct");
    assert!(res.app_path.join("PackagelessRemoteApp").is_file());
}

#[test]
fn preflight_direct_macos_needs_remote_spm_resolve_only_when_all_other_checks_pass() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("remote_app");
    let xp = repo.join("RemoteApp.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(
        repo.join("Sources/Main.swift"),
        "@main struct RemoteApp { static func main() {} }\n",
    )
    .unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/Main.swift; sourceTree = "<group>"; };
		B001 = {isa = PBXBuildFile; fileRef = F001; };
		REM1 = {
			isa = XCRemoteSwiftPackageReference;
			repositoryURL = "https://github.com/apple/swift-collections";
			requirement = { kind = exactVersion; version = 1.1.0; };
		};
		REM2 = {
			isa = XCRemoteSwiftPackageReference;
			repositoryURL = "https://github.com/apple/swift-algorithms";
			requirement = { kind = exactVersion; version = 1.2.0; };
		};
		PD01 = {isa = XCSwiftPackageProductDependency; package = REM1; productName = Collections; };
		PD02 = {isa = XCSwiftPackageProductDependency; package = REM2; productName = Algorithms; };
		GRP = {isa = PBXGroup; children = (F001,); sourceTree = "<group>"; };
		SRC = {isa = PBXSourcesBuildPhase; files = (B001,); };
		CFG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = RemoteApp;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.remoteapp;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				GENERATE_INFOPLIST_FILE = YES;
			};
			name = Debug;
		};
		CFG_REL = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = RemoteApp;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.remoteapp;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				GENERATE_INFOPLIST_FILE = YES;
			};
			name = Release;
		};
		CL = {isa = XCConfigurationList; buildConfigurations = (CFG, CFG_REL,); defaultConfigurationName = Debug; };
		TGT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL;
			buildPhases = (SRC,);
			name = RemoteApp;
			packageProductDependencies = (PD01, PD02,);
			productName = RemoteApp;
			productType = "com.apple.product-type.application";
		};
		PROJ = {
			isa = PBXProject;
			buildConfigurationList = CL;
			mainGroup = GRP;
			packageReferences = (REM1, REM2,);
			targets = (TGT,);
		};
	};
	rootObject = PROJ;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();

    // 1. Only remote checkouts missing -> NeedsRemoteSpmResolve collecting all missing identities
    //    and formatting the exact legacy fallback_reason string.
    let v_missing = preflight_direct_macos_eligibility(
        &repo,
        None,
        "RemoteApp",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    assert_eq!(
        v_missing,
        DirectAutoPreflight::NeedsRemoteSpmResolve {
            project_kind: LinuxProjectKind::XcodeProj,
            missing_identities: vec![
                "swift-collections".to_string(),
                "swift-algorithms".to_string(),
            ],
        }
    );
    assert_eq!(
        v_missing.fallback_reason().as_deref(),
        Some(
            "remote SwiftPM package 'swift-collections' has no pre-seeded local SourcePackages checkout"
        )
    );

    // 2. Release configuration still resolves remote SPM checkouts (NeedsRemoteSpmResolve),
    //    while non-remote-SPM blockers (archive mode, xcodebuild override, Podfile) MUST return
    //    Fallback, NEVER NeedsRemoteSpmResolve.
    assert!(matches!(
        preflight_direct_macos_eligibility(
            &repo,
            None,
            "RemoteApp",
            ApplePlatform::IosSimulator,
            "Release",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::NeedsRemoteSpmResolve { .. }
    ));
    assert!(matches!(
        preflight_direct_macos_eligibility(
            &repo,
            None,
            "RemoteApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "archive",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Fallback { ref reason } if reason.contains("archive")
    ));
    assert!(matches!(
        preflight_direct_macos_eligibility(
            &repo,
            None,
            "RemoteApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            true,
            &[],
        ),
        DirectAutoPreflight::Fallback { ref reason } if reason.contains("xcodebuild")
    ));

    let podfile = repo.join("Podfile");
    fs::write(&podfile, "platform :ios, '17.0'\n").unwrap();
    assert!(matches!(
        preflight_direct_macos_eligibility(
            &repo,
            None,
            "RemoteApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Fallback { ref reason } if reason.contains("CocoaPods")
    ));
    fs::remove_file(&podfile).unwrap();

    // 3. When all remote checkouts exist but one product is missing from Package.swift -> Fallback
    //    (proves check_spm_products_preflight still enforces product presence!).
    let sp_bad = td.path().join("SourcePackagesBad");
    let col_bad = sp_bad.join("checkouts/swift-collections");
    let alg_bad = sp_bad.join("checkouts/swift-algorithms");
    fs::create_dir_all(&col_bad).unwrap();
    fs::create_dir_all(&alg_bad).unwrap();
    fs::write(
        col_bad.join("Package.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"swift-collections\", products: [.library(name: \"WrongProduct\", targets: [\"WrongProduct\"])], targets: [.target(name: \"WrongProduct\")])\n",
    )
    .unwrap();
    fs::write(
        alg_bad.join("Package.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"swift-algorithms\", products: [.library(name: \"Algorithms\", targets: [\"Algorithms\"])], targets: [.target(name: \"Algorithms\")])\n",
    )
    .unwrap();
    assert!(matches!(
        preflight_direct_macos_eligibility(
            &repo,
            None,
            "RemoteApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            std::slice::from_ref(&sp_bad),
        ),
        DirectAutoPreflight::Fallback { ref reason } if reason.contains("Collections")
    ));

    // 4. Once both remote checkouts declare the expected products -> Eligible & fallback_reason() == None.
    fs::write(
        col_bad.join("Package.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"swift-collections\", products: [.library(name: \"Collections\", targets: [\"Collections\"])], targets: [.target(name: \"Collections\")])\n",
    )
    .unwrap();
    let v_ok = preflight_direct_macos_eligibility(
        &repo,
        None,
        "RemoteApp",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        std::slice::from_ref(&sp_bad),
    );
    assert_eq!(
        v_ok,
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        }
    );
    assert_eq!(v_ok.fallback_reason(), None);
}

#[test]
fn preflight_and_app_seeds_resolve_stale_spm_package_hint_across_project_packages() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("swiftfin_stale_hint");
    let xp = repo.join("Swiftfin.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(
        repo.join("Sources/Main.swift"),
        "@main struct SwiftfinApp { static func main() {} }\n",
    )
    .unwrap();

    // Real-world Swiftfin pattern: `PD02` (`productName = PulseLogHandler`) carries a stale
    // `package = REM1` (`Pulse`) reference even though `PulseLogHandler` now lives in `REM2`.
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/Main.swift; sourceTree = "<group>"; };
		B001 = {isa = PBXBuildFile; fileRef = F001; };
		REM1 = {
			isa = XCRemoteSwiftPackageReference;
			repositoryURL = "https://github.com/kean/Pulse";
			requirement = { kind = exactVersion; version = 5.0.0; };
		};
		REM2 = {
			isa = XCRemoteSwiftPackageReference;
			repositoryURL = "https://github.com/kean/PulseLogHandler";
			requirement = { kind = exactVersion; version = 5.0.0; };
		};
		PD01 = {isa = XCSwiftPackageProductDependency; package = REM1; productName = Pulse; };
		PD02 = {isa = XCSwiftPackageProductDependency; package = REM1; productName = PulseLogHandler; };
		GRP = {isa = PBXGroup; children = (F001,); sourceTree = "<group>"; };
		SRC = {isa = PBXSourcesBuildPhase; files = (B001,); };
		CFG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = Swiftfin;
				PRODUCT_BUNDLE_IDENTIFIER = org.jellyfin.swiftfin;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				GENERATE_INFOPLIST_FILE = YES;
			};
			name = Debug;
		};
		CL = {isa = XCConfigurationList; buildConfigurations = (CFG,); defaultConfigurationName = Debug; };
		TGT = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL;
			buildPhases = (SRC,);
			name = "Swiftfin iOS";
			packageProductDependencies = (PD01, PD02,);
			productName = Swiftfin;
			productType = "com.apple.product-type.application";
		};
		PROJ = {
			isa = PBXProject;
			buildConfigurationList = CL;
			mainGroup = GRP;
			packageReferences = (REM1, REM2,);
			targets = (TGT,);
		};
	};
	rootObject = PROJ;
}
"#;
    let pbx_path = xp.join("project.pbxproj");
    fs::write(&pbx_path, pbx).unwrap();

    let sp = td.path().join("SourcePackages");
    let pulse_dir = sp.join("checkouts/Pulse");
    fs::create_dir_all(&pulse_dir).unwrap();
    fs::write(
        pulse_dir.join("Package.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"Pulse\", products: [.library(name: \"Pulse\", targets: [\"Pulse\"])], targets: [.target(name: \"Pulse\")])\n",
    )
    .unwrap();

    // 1. Only `Pulse` checked out (and `PulseLogHandler` checkout missing) -> NeedsRemoteSpmResolve
    //    listing `pulseloghandler` so auto-resolve can fetch it.
    let v_partial = preflight_direct_macos_eligibility(
        &repo,
        None,
        "Swiftfin iOS",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        std::slice::from_ref(&sp),
    );
    match &v_partial {
        DirectAutoPreflight::NeedsRemoteSpmResolve {
            project_kind,
            missing_identities,
        } => {
            assert_eq!(*project_kind, LinuxProjectKind::XcodeProj);
            assert!(
                missing_identities
                    .iter()
                    .any(|id| id.eq_ignore_ascii_case("pulseloghandler")),
                "expected pulseloghandler in missing_identities, got: {missing_identities:?}"
            );
        }
        other => panic!(
            "expected NeedsRemoteSpmResolve for missing PulseLogHandler checkout, got: {other:?}"
        ),
    }

    // 2. Once `PulseLogHandler` is also checked out -> Eligible despite stale `package = Pulse` hint!
    let plh_dir = sp.join("checkouts/PulseLogHandler");
    fs::create_dir_all(&plh_dir).unwrap();
    fs::write(
        plh_dir.join("Package.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"PulseLogHandler\", products: [.library(name: \"PulseLogHandler\", targets: [\"PulseLogHandler\"])], targets: [.target(name: \"PulseLogHandler\")])\n",
    )
    .unwrap();
    assert_eq!(
        preflight_direct_macos_eligibility(
            &repo,
            None,
            "Swiftfin iOS",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            std::slice::from_ref(&sp),
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        }
    );

    // 3. Unified `spm_graph::collect_and_reconcile_pbx_spm_seeds` adds `pulseloghandler` to
    //    `remotes` and remaps the stale product hint so `load_full_spm_graph` loads & activates
    //    `PulseLogHandler` uniformly across app, test, and watch builds.
    let parsed = PbxProject::parse_xcodeproj(&pbx_path, "Debug").unwrap();
    let app_t = parsed
        .select_application_target(Some("Swiftfin iOS"))
        .unwrap();
    let order = parsed.topological_build_order(&app_t.id).unwrap();
    let seeds = crate::spm_graph::collect_and_reconcile_pbx_spm_seeds(
        &parsed,
        &order,
        std::slice::from_ref(&sp),
    );
    assert!(
        seeds.remotes.contains(&"pulseloghandler".to_string()),
        "collect_and_reconcile_pbx_spm_seeds must seed pulseloghandler remote, got: {:?}",
        seeds.remotes
    );
    assert!(
        seeds
            .products
            .iter()
            .any(|(hint, prod)| hint.as_deref() == Some("pulseloghandler")
                && prod == "PulseLogHandler"),
        "expected remapped (Some(\"pulseloghandler\"), \"PulseLogHandler\"), got: {:?}",
        seeds.products
    );
}
pub(super) fn synthetic_test_toolchain(
    root: &Path,
    mapc_bin: Option<PathBuf>,
) -> MacosDirectToolchain {
    MacosDirectToolchain {
        developer_dir: root.join("Dev"),
        toolchain_usr_dir: root.join("Dev/usr"),
        platform: ApplePlatform::IosSimulator,
        sdk_path: root.join("SDK"),
        sdk_version: "18.0".into(),
        sdk_build_version: "22A000".into(),
        xcode_product_build: "16A000".into(),
        host_os_build: "24A000".into(),
        sdk_manifest: xcloom_core::toolchain::SdkManifest {
            platform: "iphonesimulator".into(),
            canonical_name: "iphonesimulator18.0".into(),
            sdk_version: "18.0".into(),
            sdk_build_version: "22A000".into(),
            dt_xcode: None,
            dt_xcode_build: None,
            xcode_is_beta: false,
            default_deployment_target: "18.0".into(),
            min_deployment_target: None,
            max_deployment_target: None,
            build_version_platform_id: 7,
            swift_interface_compiler_version: None,
            swift_concurrency_min_target: None,
            swift_os_runtime_min_target: None,
            swift_compat_not_needed_starting_in: BTreeMap::new(),
        },
        swiftc_bin: root.join("swiftc"),
        swift_frontend_bin: None,
        swift_bin: root.join("swift"),
        clang_bin: root.join("clang"),
        ld_bin: root.join("ld"),
        ar_bin: root.join("ar"),
        actool_bin: root.join("actool"),
        ibtool_bin: None,
        metal_bin: None,
        metallib_bin: None,
        xcstringstool_bin: None,
        momc_bin: None,
        mapc_bin,
        intentbuilderc_bin: None,
        coremlc_bin: None,
        scntool_bin: None,
        dsymutil_bin: None,
        lipo_bin: None,
        strip_bin: None,
        appintents_processor_bin: None,
        appintents_nl_processor_bin: None,
        platform_dev_dir: root.join("Platform"),
        xctest_agent_bin: None,
        testing_plugin_dir: None,
        swift_version: "6.0".into(),
        clang_version: "16.0".into(),
        frontend_plugin_args: Vec::new(),
    }
}

#[test]
fn pbx_aggregate_target_ordering_preflight_script_execution_and_legacy_rejection() {
    use crate::pbxproj_build::collect_plan_unsupported_inputs;
    use crate::unsupported::PRODUCT_TYPE_AGGREGATE;

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("AggRepo");
    let xp = repo.join("Demo.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(
        repo.join("Sources/Main.swift"),
        "@main struct DemoMain { static func main() {} }\n",
    )
    .unwrap();

    // App -> AggTop -> AggBase (transitive aggregate targets, plus SDKROOT = macosx on AggBase
    // to prove `target_supports_platform` returns true for PRODUCT_TYPE_AGGREGATE).
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/Main.swift; sourceTree = "<group>"; };
		B001 = {isa = PBXBuildFile; fileRef = F001; };
		GRP = {isa = PBXGroup; children = (F001,); sourceTree = "<group>"; };
		SRC = {isa = PBXSourcesBuildPhase; files = (B001,); };
		SH_BASE = {
			isa = PBXShellScriptBuildPhase;
			name = "GenerateBase";
			files = ();
			inputPaths = ();
			outputPaths = ("$(SRCROOT)/Sources/GeneratedBase.swift");
			shellPath = /bin/sh;
			shellScript = "printf 'public let baseStamp = \"%s\"\n' \"$CUSTOM_AGG_TAG\" > \"$SCRIPT_OUTPUT_FILE_0\"";
		};
		SH_TOP = {
			isa = PBXShellScriptBuildPhase;
			name = "GenerateTop";
			files = ();
			inputPaths = ("$(SRCROOT)/Sources/GeneratedBase.swift");
			outputPaths = ("$(SRCROOT)/Sources/GeneratedTop.swift");
			shellPath = /bin/sh;
			shellScript = "cat \"$SCRIPT_INPUT_FILE_0\" > \"$SCRIPT_OUTPUT_FILE_0\" && printf 'public let topOk = true\n' >> \"$SCRIPT_OUTPUT_FILE_0\"";
		};
		CFG_APP = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				PRODUCT_NAME = Demo;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.aggdemo;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				GENERATE_INFOPLIST_FILE = YES;
			};
		};
		CL_APP = {isa = XCConfigurationList; buildConfigurations = (CFG_APP,); defaultConfigurationName = Debug; };
		CFG_BASE = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				SDKROOT = macosx;
				SUPPORTED_PLATFORMS = macosx;
				CUSTOM_AGG_TAG = "wave11b";
			};
		};
		CL_BASE = {isa = XCConfigurationList; buildConfigurations = (CFG_BASE,); defaultConfigurationName = Debug; };
		DEP_BASE = {isa = PBXTargetDependency; target = AGG_BASE; };
		DEP_TOP = {isa = PBXTargetDependency; target = AGG_TOP; };
		AGG_BASE = {
			isa = PBXAggregateTarget;
			name = "Agg Base";
			buildConfigurationList = CL_BASE;
			buildPhases = (SH_BASE,);
			dependencies = ();
		};
		AGG_TOP = {
			isa = PBXAggregateTarget;
			name = "Agg Top";
			buildConfigurationList = CL_APP;
			buildPhases = (SH_TOP,);
			dependencies = (DEP_BASE,);
		};
		APP = {
			isa = PBXNativeTarget;
			name = Demo;
			productName = Demo;
			productType = "com.apple.product-type.application";
			buildConfigurationList = CL_APP;
			buildPhases = (SRC,);
			dependencies = (DEP_TOP,);
		};
		PROJ = {
			isa = PBXProject;
			buildConfigurationList = CL_APP;
			mainGroup = GRP;
			targets = (AGG_BASE, AGG_TOP, APP,);
		};
	};
	rootObject = PROJ;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();

    let proj = PbxProject::parse_xcodeproj(&xp, "Debug").unwrap();
    let app = proj.select_application_target(Some("Demo")).unwrap();
    let order = proj.topological_build_order(&app.id).unwrap();
    let names: Vec<&str> = order.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, vec!["Agg Base", "Agg Top", "Demo"]);
    assert_eq!(order[0].product_type, PRODUCT_TYPE_AGGREGATE);
    assert_eq!(order[1].product_type, PRODUCT_TYPE_AGGREGATE);
    assert!(
        target_supports_platform(order[0], ApplePlatform::IosSimulator),
        "PBXAggregateTarget must support iOS Simulator even with SDKROOT=macosx"
    );

    // Linux unsupported plan check preserves `aggregate-target` and does NOT emit duplicate `product-type`.
    let linux_issues = collect_plan_unsupported_inputs(&proj, app, &order);
    assert!(
        linux_issues
            .iter()
            .any(|u| u.category == "aggregate-target"),
        "Linux plan must keep aggregate-target unsupported: {linux_issues:?}"
    );
    assert!(
        !linux_issues.iter().any(|u| u.category == "product-type"),
        "PRODUCT_TYPE_AGGREGATE must not emit duplicate product-type issue: {linux_issues:?}"
    );

    // Direct macOS preflight: Eligible when trusted (`untrusted_pr = false`), Fallback under `--untrusted-pr`.
    assert_eq!(
        preflight_direct_macos_eligibility(
            &repo,
            None,
            "Demo",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        }
    );
    assert!(matches!(
        preflight_direct_macos_eligibility(
            &repo,
            None,
            "Demo",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            true,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Fallback { reason } if reason.contains("--untrusted-pr")
    ));

    // Execute both aggregate targets via `build_aggregate_target_direct` in topological order
    // (runs on Linux + macOS using only `/bin/sh`!).
    let tc = synthetic_test_toolchain(td.path(), None);
    let mut opts =
        MacosDirectBuildOptions::new(&repo, td.path().join("work"), td.path().join("cache"));
    opts.allow_untrusted_plugins = true;
    opts.allow_run_scripts = true;
    let stat_cache = StatHashCache::load(&opts.cache_dir);
    let hdr_cache = std::sync::Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let mc_dir = td.path().join("mc");
    fs::create_dir_all(&mc_dir).unwrap();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &opts.cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mc_dir,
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
    let mut built_deps = BTreeMap::new();
    for agg in &order[..2] {
        let (built, _) =
            build_aggregate_target_direct(agg, &proj, &opts.project_path, &opts, &ctx).unwrap();
        assert_eq!(built.product_type, PRODUCT_TYPE_AGGREGATE);
        assert!(built.link_path.is_none());
        assert!(built.framework_bundle.is_none());
        assert!(built.appex_bundle.is_none());
        assert!(built.swiftmodule_dir.is_none());
        built_deps.insert(agg.id.clone(), built);
    }
    let gen_top = fs::read_to_string(repo.join("Sources/GeneratedTop.swift")).unwrap();
    assert!(gen_top.contains("baseStamp = \"wave11b\""), "{gen_top}");
    assert!(gen_top.contains("topOk = true"), "{gen_top}");

    // Empty-script aggregate target STILL falls back under `--untrusted-pr`.
    let no_script_repo = td.path().join("AggNoScriptRepo");
    let no_script_xp = no_script_repo.join("Demo.xcodeproj");
    fs::create_dir_all(&no_script_xp).unwrap();
    fs::create_dir_all(no_script_repo.join("Sources")).unwrap();
    fs::write(
        no_script_repo.join("Sources/Main.swift"),
        "import Foundation\n",
    )
    .unwrap();
    let pbx_no_script = pbx
        .replace("buildPhases = (SH_BASE,);", "buildPhases = ();")
        .replace("buildPhases = (SH_TOP,);", "buildPhases = ();");
    fs::write(no_script_xp.join("project.pbxproj"), pbx_no_script).unwrap();
    assert!(matches!(
        preflight_direct_macos_eligibility(
            &no_script_repo,
            None,
            "Demo",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            true,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Fallback { reason } if reason.contains("aggregate-target")
    ));

    // PBXLegacyTarget is wired into `dependency_target_ids`, eligible on trusted builds,
    // and falls back under `--untrusted-pr` (arbitrary external build tool).
    let legacy_repo = td.path().join("LegacyRepo");
    let legacy_xp = legacy_repo.join("Legacy.xcodeproj");
    fs::create_dir_all(&legacy_xp).unwrap();
    fs::create_dir_all(legacy_repo.join("Sources")).unwrap();
    fs::write(
        legacy_repo.join("Sources/Main.swift"),
        "import Foundation\n",
    )
    .unwrap();
    let legacy_pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/Main.swift; sourceTree = "<group>"; };
		B001 = {isa = PBXBuildFile; fileRef = F001; };
		GRP = {isa = PBXGroup; children = (F001,); sourceTree = "<group>"; };
		SRC = {isa = PBXSourcesBuildPhase; files = (B001,); };
		CFG = {isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = Legacy; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.legacy; GENERATE_INFOPLIST_FILE = YES; }; };
		CL = {isa = XCConfigurationList; buildConfigurations = (CFG,); defaultConfigurationName = Debug; };
		LEG = {isa = PBXLegacyTarget; name = MakeIt; buildToolPath = /usr/bin/make; buildConfigurationList = CL; dependencies = (); };
		DEP = {isa = PBXTargetDependency; target = LEG; };
		APP = {isa = PBXNativeTarget; name = Legacy; productName = Legacy; productType = "com.apple.product-type.application"; buildConfigurationList = CL; buildPhases = (SRC,); dependencies = (DEP,); };
		PROJ = {isa = PBXProject; buildConfigurationList = CL; mainGroup = GRP; targets = (LEG, APP,); };
	};
	rootObject = PROJ;
}
"#;
    fs::write(legacy_xp.join("project.pbxproj"), legacy_pbx).unwrap();
    let legacy_proj = PbxProject::parse_xcodeproj(&legacy_xp, "Debug").unwrap();
    let legacy_app = legacy_proj
        .select_application_target(Some("Legacy"))
        .unwrap();
    assert_eq!(
        legacy_app.dependency_target_ids,
        vec!["LEG".to_string()],
        "PBXLegacyTarget must be tracked in dependency_target_ids for native execution"
    );
    assert_eq!(
        preflight_direct_macos_eligibility(
            &legacy_repo,
            None,
            "Legacy",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        }
    );
    assert!(matches!(
        preflight_direct_macos_eligibility(
            &legacy_repo,
            None,
            "Legacy",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            true,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Fallback { reason }
            if reason.contains("untrusted-pr") && reason.contains("PBXLegacyTarget")
    ));
}

#[test]
fn xcstickers_eligible_on_direct_macos_in_asset_catalogs_and_unsupported_on_linux() {
    use crate::pbxproj_build::collect_plan_unsupported_inputs;

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("StickersRepo");
    let xp = repo.join("Demo.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(repo.join("Resources/Stickers.xcstickers/Pack.stickerpack")).unwrap();
    fs::write(repo.join("Sources/Main.swift"), "import Foundation\n").unwrap();
    fs::write(
        repo.join("Resources/Stickers.xcstickers/Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/Main.swift; sourceTree = "<group>"; };
		F002 = {isa = PBXFileReference; lastKnownFileType = folder.stickers; path = Resources/Stickers.xcstickers; sourceTree = "<group>"; };
		B001 = {isa = PBXBuildFile; fileRef = F001; };
		B002 = {isa = PBXBuildFile; fileRef = F002; };
		GRP = {isa = PBXGroup; children = (F001, F002,); sourceTree = "<group>"; };
		SRC = {isa = PBXSourcesBuildPhase; files = (B001,); };
		RES = {isa = PBXResourcesBuildPhase; files = (B002,); };
		CFG = {isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = Demo; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.stickers; GENERATE_INFOPLIST_FILE = YES; }; };
		CL = {isa = XCConfigurationList; buildConfigurations = (CFG,); defaultConfigurationName = Debug; };
		APP = {isa = PBXNativeTarget; name = Demo; productName = Demo; productType = "com.apple.product-type.application"; buildConfigurationList = CL; buildPhases = (SRC, RES,); dependencies = (); };
		PROJ = {isa = PBXProject; buildConfigurationList = CL; mainGroup = GRP; targets = (APP,); };
	};
	rootObject = PROJ;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();

    let proj = PbxProject::parse_xcodeproj(&xp, "Debug").unwrap();
    let app = proj.select_application_target(Some("Demo")).unwrap();
    let order = proj.topological_build_order(&app.id).unwrap();

    // Included in `target_asset_catalogs` so macOS `actool` compiles it alongside `.xcassets`.
    let cats = target_asset_catalogs(app);
    assert!(
        cats.iter().any(|p| p.ends_with("Stickers.xcstickers")),
        "expected Stickers.xcstickers in target_asset_catalogs, got {cats:?}"
    );

    // Still reported as `compiled-resource` for Linux headless builds.
    let linux_issues = collect_plan_unsupported_inputs(&proj, app, &order);
    assert!(
        linux_issues
            .iter()
            .any(|u| u.category == "compiled-resource" && u.item.ends_with(".xcstickers")),
        "expected compiled-resource for .xcstickers on Linux, got {linux_issues:?}"
    );

    // Filtered out on macOS Direct Engine and Eligible in preflight!
    let direct_issues = filter_direct_plan_unsupported_inputs(
        &proj,
        app,
        &order,
        true,
        ApplePlatform::IosSimulator,
        &crate::product_spec::live::ActiveXcodeSpecs::TestAssumeMatched,
        super::eligibility::EligibilityContext::default(),
    );
    assert!(
        direct_issues.is_empty(),
        "expected 0 direct-engine issues for .xcstickers, got {direct_issues:?}"
    );
    assert_eq!(
        preflight_direct_macos_eligibility(
            &repo,
            None,
            "Demo",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        }
    );
}

#[test]
fn xcmappingmodel_parsed_preflight_gated_and_compile_mapc_cached_hits_and_invalidates() {
    use crate::pbxproj_build::collect_plan_unsupported_inputs;
    use crate::spm_graph::StatHashCache;
    use std::sync::Mutex;

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("MapcRepo");
    let xp = repo.join("Demo.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    fs::create_dir_all(repo.join("Sources/V1toV2.xcmappingmodel")).unwrap();
    fs::create_dir_all(repo.join("Resources/V2toV3.xcmappingmodel")).unwrap();
    fs::write(repo.join("Sources/Main.swift"), "import Foundation\n").unwrap();
    let xml1 = repo.join("Sources/V1toV2.xcmappingmodel/xcmapping.xml");
    let xml2 = repo.join("Resources/V2toV3.xcmappingmodel/xcmapping.xml");
    fs::write(&xml1, "<mapping version=\"1\"/>").unwrap();
    fs::write(&xml2, "<mapping version=\"2\"/>").unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/Main.swift; sourceTree = "<group>"; };
		F002 = {isa = PBXFileReference; lastKnownFileType = wrapper.xcmappingmodel; path = Sources/V1toV2.xcmappingmodel; sourceTree = "<group>"; };
		F003 = {isa = PBXFileReference; lastKnownFileType = wrapper.xcmappingmodel; path = Resources/V2toV3.xcmappingmodel; sourceTree = "<group>"; };
		B001 = {isa = PBXBuildFile; fileRef = F001; };
		B002 = {isa = PBXBuildFile; fileRef = F002; };
		B003 = {isa = PBXBuildFile; fileRef = F003; };
		GRP = {isa = PBXGroup; children = (F001, F002, F003,); sourceTree = "<group>"; };
		SRC = {isa = PBXSourcesBuildPhase; files = (B001, B002,); };
		RES = {isa = PBXResourcesBuildPhase; files = (B003,); };
		CFG = {isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = Demo; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.mapcdemo; GENERATE_INFOPLIST_FILE = YES; }; };
		CL = {isa = XCConfigurationList; buildConfigurations = (CFG,); defaultConfigurationName = Debug; };
		APP = {isa = PBXNativeTarget; name = Demo; productName = Demo; productType = "com.apple.product-type.application"; buildConfigurationList = CL; buildPhases = (SRC, RES,); dependencies = (); };
		PROJ = {isa = PBXProject; buildConfigurationList = CL; mainGroup = GRP; targets = (APP,); };
	};
	rootObject = PROJ;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();

    let proj = PbxProject::parse_xcodeproj(&xp, "Debug").unwrap();
    let app = proj.select_application_target(Some("Demo")).unwrap();
    let order = proj.topological_build_order(&app.id).unwrap();
    assert_eq!(app.core_data_mapping_models.len(), 2);
    assert!(app
        .core_data_mapping_models
        .iter()
        .any(|p| p.ends_with("V1toV2.xcmappingmodel")));
    assert!(app
        .core_data_mapping_models
        .iter()
        .any(|p| p.ends_with("V2toV3.xcmappingmodel")));

    // Linux still sees `core-data-model`, while direct-engine filter accepts it.
    let linux_issues = collect_plan_unsupported_inputs(&proj, app, &order);
    assert_eq!(
        linux_issues
            .iter()
            .filter(|u| u.category == "core-data-model")
            .count(),
        2
    );
    assert!(filter_direct_plan_unsupported_inputs(
        &proj,
        app,
        &order,
        true,
        ApplePlatform::IosSimulator,
        &crate::product_spec::live::ActiveXcodeSpecs::TestAssumeMatched,
        super::eligibility::EligibilityContext::default(),
    )
    .is_empty());

    // `developer_dir_has_mapc` and preflight honor the resolved `developer_dir`.
    let fake_dev = td.path().join("FakeXcode");
    fs::create_dir_all(fake_dev.join("usr/bin")).unwrap();
    assert!(!super::toolchain::developer_dir_has_mapc(Some(&fake_dev)));
    assert!(matches!(
        preflight_direct_macos_eligibility_with_developer_dir(
            &repo,
            None,
            "Demo",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
            Some(&fake_dev),
            None,
        ),
        DirectAutoPreflight::Fallback { reason } if reason.contains("mapc")
    ));
    let stub_mapc = fake_dev.join("usr/bin/mapc");
    xcloom_test_support::write_cached_stub_script(
        &stub_mapc,
        r#"#!/bin/sh
src="$1"
dst="$2"
flag="$3"
if [ "$flag" != "--mapc-no-warnings" ]; then
  echo "missing --mapc-no-warnings" >&2
  exit 2
fi
cat "$src/xcmapping.xml" > "$dst"
printf '\n#compiled-cdm\n' >> "$dst"
"#,
    );
    assert!(super::toolchain::developer_dir_has_mapc(Some(&fake_dev)));
    assert_eq!(
        preflight_direct_macos_eligibility_with_developer_dir(
            &repo,
            None,
            "Demo",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
            Some(&fake_dev),
            None,
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        }
    );

    // Preflight with `None` agrees with `developer_dir_has_mapc(None)`.
    let verdict = preflight_direct_macos_eligibility(
        &repo,
        None,
        "Demo",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    if super::toolchain::developer_dir_has_mapc(None) {
        assert_eq!(
            verdict,
            DirectAutoPreflight::Eligible {
                project_kind: LinuxProjectKind::XcodeProj,
            }
        );
    } else {
        assert!(matches!(
            verdict,
            DirectAutoPreflight::Fallback { reason } if reason.contains("mapc")
        ));
    }

    // Exercise `compile_mapc_cached`: cold compile -> CAS hit -> content change invalidation.
    let tc = synthetic_test_toolchain(td.path(), Some(stub_mapc));
    let cache_dir = td.path().join("cas");
    let shared_mc = td.path().join("mc");
    let bundle_dir = td.path().join("Demo.app");
    let stat_cache = StatHashCache::load(&cache_dir);
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &shared_mc,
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

    let d1 = compute_bundle_resources_digest(
        app,
        &proj.source_root,
        "17.0",
        &tc,
        &["iphone".to_string()],
        "en",
    )
    .unwrap();

    compile_mapc_cached(
        &app.core_data_mapping_models,
        &proj.source_root,
        &bundle_dir,
        &ctx,
    )
    .unwrap();
    assert_eq!(
        counters.misses.load(std::sync::atomic::Ordering::Relaxed),
        2
    );
    assert_eq!(counters.hits.load(std::sync::atomic::Ordering::Relaxed), 0);
    assert!(bundle_dir.join("V1toV2.cdm").is_file());
    assert!(bundle_dir.join("V2toV3.cdm").is_file());
    assert!(fs::read_to_string(bundle_dir.join("V1toV2.cdm"))
        .unwrap()
        .contains("version=\"1\""));
    let cas_mapc_entries = |dir: &Path| -> usize {
        fs::read_dir(dir.join("mapc"))
            .unwrap()
            .flatten()
            .filter(|e| e.path().is_dir())
            .count()
    };
    assert_eq!(cas_mapc_entries(&cache_dir), 2);

    // Second run with identical contents must hit CAS for both mapping models.
    let bundle_dir_2 = td.path().join("Demo2.app");
    compile_mapc_cached(
        &app.core_data_mapping_models,
        &proj.source_root,
        &bundle_dir_2,
        &ctx,
    )
    .unwrap();
    assert_eq!(
        counters.misses.load(std::sync::atomic::Ordering::Relaxed),
        2
    );
    assert_eq!(counters.hits.load(std::sync::atomic::Ordering::Relaxed), 2);
    assert!(bundle_dir_2.join("V1toV2.cdm").is_file());

    // Mutating one mapping model invalidates its digest and recompiles only that one.
    fs::write(&xml1, "<mapping version=\"1-edited\"/>").unwrap();
    let d2 = compute_bundle_resources_digest(
        app,
        &proj.source_root,
        "17.0",
        &tc,
        &["iphone".to_string()],
        "en",
    )
    .unwrap();
    assert_ne!(
        d1, d2,
        "modifying .xcmappingmodel must invalidate bundle resources digest"
    );

    compile_mapc_cached(
        &app.core_data_mapping_models,
        &proj.source_root,
        &bundle_dir_2,
        &ctx,
    )
    .unwrap();
    assert_eq!(cas_mapc_entries(&cache_dir), 3);
    assert_eq!(
        counters.misses.load(std::sync::atomic::Ordering::Relaxed),
        3
    );
    assert_eq!(counters.hits.load(std::sync::atomic::Ordering::Relaxed), 3);
    assert!(fs::read_to_string(bundle_dir_2.join("V1toV2.cdm"))
        .unwrap()
        .contains("version=\"1-edited\""));
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn direct_macos_aggregate_target_codegen_and_mapc_probe_oracle() {
    let tc = probe_macos_direct_toolchain(ApplePlatform::IosSimulator, None)
        .expect("probe macOS Xcode direct toolchain");
    assert!(
        tc.mapc_bin.as_ref().is_some_and(|p| p.is_file()),
        "expected Xcode mapc binary to be discovered by probe_macos_direct_toolchain"
    );

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("AggCodegenApp");
    let xp = repo.join("AggCodegenApp.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(
        repo.join("Sources/Main.swift"),
        r#"@main
struct AggCodegenMain {
    static func main() {
        precondition(generatedBuildTag == "from-aggregate")
    }
}
"#,
    )
    .unwrap();
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F001 = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/Main.swift; sourceTree = "<group>"; };
		F002 = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/GeneratedTag.swift; sourceTree = "<group>"; };
		B001 = {isa = PBXBuildFile; fileRef = F001; };
		B002 = {isa = PBXBuildFile; fileRef = F002; };
		GRP = {isa = PBXGroup; children = (F001, F002,); sourceTree = "<group>"; };
		SRC = {isa = PBXSourcesBuildPhase; files = (B001, B002,); };
		SH_GEN = {
			isa = PBXShellScriptBuildPhase;
			name = "GenerateTag";
			files = ();
			inputPaths = ();
			outputPaths = ("$(SRCROOT)/Sources/GeneratedTag.swift");
			shellPath = /bin/sh;
			shellScript = "printf 'let generatedBuildTag = \"from-aggregate\"\n' > \"$SCRIPT_OUTPUT_FILE_0\"";
		};
		CFG = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				PRODUCT_NAME = AggCodegenApp;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.aggcodegen;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SWIFT_VERSION = 5.0;
				GENERATE_INFOPLIST_FILE = YES;
			};
		};
		CL = {isa = XCConfigurationList; buildConfigurations = (CFG,); defaultConfigurationName = Debug; };
		AGG = {
			isa = PBXAggregateTarget;
			name = CodegenAgg;
			buildConfigurationList = CL;
			buildPhases = (SH_GEN,);
			dependencies = ();
		};
		DEP_AGG = {isa = PBXTargetDependency; target = AGG; };
		APP = {
			isa = PBXNativeTarget;
			name = AggCodegenApp;
			productName = AggCodegenApp;
			productType = "com.apple.product-type.application";
			buildConfigurationList = CL;
			buildPhases = (SRC,);
			dependencies = (DEP_AGG,);
		};
		PROJ = {
			isa = PBXProject;
			buildConfigurationList = CL;
			mainGroup = GRP;
			targets = (AGG, APP,);
		};
	};
	rootObject = PROJ;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();

    let mut opts =
        MacosDirectBuildOptions::new(&repo, td.path().join("work"), td.path().join("cache"));
    opts.platform = ApplePlatform::IosSimulator;
    opts.allow_run_scripts = true;
    let res = build_macos_direct(&opts)
        .expect("app depending on PBXAggregateTarget generating a Swift file must build cleanly");
    assert_eq!(res.engine, "direct");
    assert!(res.app_path.join("AggCodegenApp").is_file());
    assert!(repo.join("Sources/GeneratedTag.swift").is_file());
}
#[test]
fn staged_framework_underlying_and_export_and_c_flags_respect_modules_and_pch() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let work = td.path().join("work");
    let gen_hdr_dir = work.join("swift-gen");
    let mc_dir = td.path().join("module-cache");
    fs::create_dir_all(repo.join("MyFw/Headers")).unwrap();
    fs::create_dir_all(repo.join("MyFw/Private")).unwrap();
    fs::create_dir_all(&gen_hdr_dir).unwrap();
    fs::create_dir_all(&mc_dir).unwrap();

    let umb_h = repo.join("MyFw/Headers/MyFw.h");
    let pub_h = repo.join("MyFw/Headers/MyObjC.h");
    let priv_h = repo.join("MyFw/Private/MyInternal.h");
    let pch = repo.join("MyFw/MyFw.pch");
    let objc_m = repo.join("MyFw/MyObjC.m");
    let no_pch_c = repo.join("MyFw/Raw.c");
    fs::write(&umb_h, "#import <MyFw/MyObjC.h>\n").unwrap();
    fs::write(&pub_h, "int my_objc_v(void);\n").unwrap();
    fs::write(&priv_h, "int my_priv_v(void);\n").unwrap();
    fs::write(&pch, "#define MY_PCH_TAG 1\n").unwrap();
    fs::write(&objc_m, "#import <MyFw/MyObjC.h>\n").unwrap();
    fs::write(&no_pch_c, "int raw_v(void) { return 1; }\n").unwrap();
    fs::write(
        gen_hdr_dir.join("MyFw-Swift.h"),
        "// generated swift header\n",
    )
    .unwrap();

    let mut settings = BTreeMap::new();
    settings.insert("DEFINES_MODULE".into(), "YES".into());
    let target = ResolvedPbxTarget {
        id: "FW1".into(),
        name: "MyFw".into(),
        product_name: "MyFw".into(),
        module_name: "MyFw".into(),
        product_type: "com.apple.product-type.framework".into(),
        bundle_id: "io.xcloom.myfw".into(),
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
        public_headers: vec![umb_h.clone(), pub_h.clone()],
        private_headers: vec![priv_h.clone()],
        project_headers: Vec::new(),
        prefix_header: Some(pch.clone()),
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
        build_settings: settings,
        settings_diagnostics: Vec::new(),
    };

    let stage1 = stage_framework_underlying(&target, &work).unwrap();
    assert!(stage1.has_modulemap);
    let s1_fw = stage1.fw_parent_dir.join("MyFw.framework");
    let s1_mm = fs::read_to_string(s1_fw.join("Modules/module.modulemap")).unwrap();
    assert!(s1_mm.contains("framework module MyFw"));
    assert!(s1_mm.contains("umbrella header \"MyFw.h\""));
    assert!(!s1_mm.contains("MyFw.Swift"));
    assert!(s1_fw.join("Headers/MyObjC.h").exists());
    assert!(s1_fw.join("PrivateHeaders/MyInternal.h").exists());

    let stage2 =
        stage_framework_export(&target, &work, Some(&gen_hdr_dir), Some("MyFw-Swift.h")).unwrap();
    assert!(stage2.has_modulemap);
    let s2_fw = stage2.fw_parent_dir.join("MyFw.framework");
    let s2_mm = fs::read_to_string(s2_fw.join("Modules/module.modulemap")).unwrap();
    assert!(s2_mm.contains("umbrella header \"MyFw.h\""));
    assert!(s2_mm.contains("module MyFw.Swift"));
    assert!(s2_mm.contains("header \"MyFw-Swift.h\""));
    assert!(s2_fw.join("Headers/MyFw-Swift.h").is_file());

    let stat_cache = crate::spm_graph::StatHashCache::load(td.path());
    let hdr_dir_cache = std::sync::Mutex::new(BTreeMap::new());
    let fw_dirs = vec![stage2.fw_parent_dir.clone()];
    let hdr_fps = compute_c_target_hdr_fingerprints(
        &[],
        Some(&gen_hdr_dir),
        &fw_dirs,
        &[],
        &[],
        Some(&pch),
        &repo,
        &hdr_dir_cache,
        &stat_cache,
    )
    .unwrap();
    assert_ne!(hdr_fps.with_pch, hdr_fps.without_pch);

    let objc_src = crate::pbxproj_build::PbxSourceFile {
        path: objc_m,
        language: crate::pbxproj_build::SourceLanguage::ObjC,
        compiler_flags: Vec::new(),
    };
    let (m_flags, m_unhashed, m_fp) = build_c_source_compile_args(&CSourceCompileArgsSpec {
        target: &target,
        src: &objc_src,
        triple: "arm64-apple-ios17.0-simulator",
        sdk_path: Path::new("/SDK"),
        developer_dir: None,
        is_debug: true,
        is_appex: false,
        emit_debug_info: true,
        source_root: &repo,
        shared_module_cache: &mc_dir,
        generated_hdr_dir: Some(&gen_hdr_dir),
        effective_header_dirs: &[],
        framework_dirs: &fw_dirs,
        dep_modulemaps: &[],
        own_framework_module_name: Some("MyFw"),
        extra_c_defs: &[],
        extra_cflags: &[],
        extra_cxxflags: &[],
        xcf_clang_flags: &[],
        extra_pre_flags: &[],
        hdr_fps: &hdr_fps,
    });
    assert!(m_flags.contains(&"-fmodules".to_string()));
    assert!(m_flags.contains(&"-fmodule-name=MyFw".to_string()));
    assert!(m_unhashed
        .iter()
        .any(|a| a.starts_with("-fmodules-cache-path=")));
    assert!(m_unhashed.contains(&"-include".to_string()));
    assert!(m_unhashed.contains(&pch.display().to_string()));
    assert_eq!(m_fp, hdr_fps.with_pch);

    // Plain C source passes real Clang flags through, does NOT enable ObjC `-fmodules`, and
    // still includes the target's prefix header; Assembly sources never receive `-include <pch>`
    // and select the `without_pch` fingerprint.
    let c_src = crate::pbxproj_build::PbxSourceFile {
        path: no_pch_c.clone(),
        language: crate::pbxproj_build::SourceLanguage::C,
        compiler_flags: vec!["-Wno-unused".into()],
    };
    let (c_flags, c_unhashed, c_fp) = build_c_source_compile_args(&CSourceCompileArgsSpec {
        target: &target,
        src: &c_src,
        triple: "arm64-apple-ios17.0-simulator",
        sdk_path: Path::new("/SDK"),
        developer_dir: None,
        is_debug: true,
        is_appex: false,
        emit_debug_info: true,
        source_root: &repo,
        shared_module_cache: &mc_dir,
        generated_hdr_dir: Some(&gen_hdr_dir),
        effective_header_dirs: &[],
        framework_dirs: &fw_dirs,
        dep_modulemaps: &[],
        own_framework_module_name: Some("MyFw"),
        extra_c_defs: &[],
        extra_cflags: &[],
        extra_cxxflags: &[],
        xcf_clang_flags: &[],
        extra_pre_flags: &[],
        hdr_fps: &hdr_fps,
    });
    assert!(!c_flags.contains(&"-fmodules".to_string()));
    assert!(c_flags.contains(&"-Wno-unused".to_string()));
    assert!(c_unhashed.contains(&"-include".to_string()));
    assert!(!c_unhashed
        .iter()
        .any(|a| a.starts_with("-fmodules-cache-path=")));
    assert_eq!(c_fp, hdr_fps.with_pch);

    let asm_src = crate::pbxproj_build::PbxSourceFile {
        path: repo.join("MyFw/asm.s"),
        language: crate::pbxproj_build::SourceLanguage::Assembly,
        compiler_flags: Vec::new(),
    };
    let (_asm_flags, asm_unhashed, asm_fp) = build_c_source_compile_args(&CSourceCompileArgsSpec {
        target: &target,
        src: &asm_src,
        triple: "arm64-apple-ios17.0-simulator",
        sdk_path: Path::new("/SDK"),
        developer_dir: None,
        is_debug: true,
        is_appex: false,
        emit_debug_info: true,
        source_root: &repo,
        shared_module_cache: &mc_dir,
        generated_hdr_dir: Some(&gen_hdr_dir),
        effective_header_dirs: &[],
        framework_dirs: &fw_dirs,
        dep_modulemaps: &[],
        own_framework_module_name: Some("MyFw"),
        extra_c_defs: &[],
        extra_cflags: &[],
        extra_cxxflags: &[],
        xcf_clang_flags: &[],
        extra_pre_flags: &[],
        hdr_fps: &hdr_fps,
    });
    assert!(!asm_unhashed.contains(&"-include".to_string()));
    assert_eq!(asm_fp, hdr_fps.without_pch);

    // Explicit `MODULEMAP_FILE` pointing to a missing file MUST fail closed instead of silently
    // generating an umbrella modulemap.
    let mut missing_mm_target = target.clone();
    missing_mm_target.modulemap_file = Some(repo.join("MyFw/DoesNotExist.modulemap"));
    let err_under = stage_framework_underlying(&missing_mm_target, &work)
        .expect_err("missing MODULEMAP_FILE must fail closed in stage_framework_underlying");
    assert!(
        err_under.to_string().contains("MODULEMAP_FILE"),
        "expected MODULEMAP_FILE error, got: {err_under}"
    );
    let err_export = stage_framework_export(&missing_mm_target, &work, None, None)
        .expect_err("missing MODULEMAP_FILE must fail closed in stage_framework_export");
    assert!(
        err_export.to_string().contains("MODULEMAP_FILE"),
        "expected MODULEMAP_FILE error, got: {err_export}"
    );

    // Verify `MacosDirectTestBuildOptions` keeps `allow_run_scripts` distinct from
    // `allow_untrusted_plugins` (safe default: `allow_run_scripts == false`).
    let test_opts = MacosDirectTestBuildOptions::new(&repo, &work, td.path().join("tcache"));
    assert!(test_opts.allow_untrusted_plugins);
    assert!(!test_opts.allow_run_scripts);
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn direct_macos_mixed_objc_swift_framework_with_pch_and_incremental_rebuild_oracle() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("MixedFwApp");
    let xp = repo.join("MixedFwApp.xcodeproj");
    let work_dir = td.path().join("work");
    let cache_dir = td.path().join("cache");

    fs::create_dir_all(&xp).unwrap();
    fs::create_dir_all(repo.join("MyFw/Headers")).unwrap();
    fs::create_dir_all(repo.join("MyFw/Private")).unwrap();
    fs::create_dir_all(repo.join("MyFw/Sources")).unwrap();
    fs::create_dir_all(repo.join("MyApp/Sources")).unwrap();

    // Framework headers, prefix header, Swift (importing underlying ObjC module), and ObjC
    // (importing both `<MyFw/MyObjC.h>`, `<MyFw/MyInternal.h>`, and `<MyFw/MyFw-Swift.h>`).
    fs::write(
        repo.join("MyFw/Headers/MyFw.h"),
        "#import <Foundation/Foundation.h>\n#import <MyFw/MyObjC.h>\n",
    )
    .unwrap();
    fs::write(
        repo.join("MyFw/Headers/MyObjC.h"),
        r#"#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN
@interface MyObjC : NSObject
+ (NSInteger)baseValue;
+ (NSInteger)roundTripThroughSwift;
@end
NS_ASSUME_NONNULL_END
"#,
    )
    .unwrap();
    fs::write(
        repo.join("MyFw/Private/MyInternal.h"),
        "#pragma once\nstatic inline int my_fw_internal_bonus(void) { return 5; }\n",
    )
    .unwrap();
    fs::write(
        repo.join("MyFw/MyFw.pch"),
        "#ifdef __OBJC__\n#import <Foundation/Foundation.h>\n#define MY_FW_PCH_OFFSET 10\n#endif\n",
    )
    .unwrap();
    fs::write(
        repo.join("MyFw/Sources/MyFwSwift.swift"),
        r#"import Foundation

@objc public class MyFwSwiftBridge: NSObject {
    @objc public class func doubledBase() -> Int {
        return MyObjC.baseValue() * 2
    }
}

public func myFwCombined() -> Int {
    return MyObjC.baseValue() + MyFwSwiftBridge.doubledBase()
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("MyFw/Sources/MyObjC.m"),
        r#"#import <MyFw/MyObjC.h>
#import <MyFw/MyInternal.h>
#import <MyFw/MyFw-Swift.h>

@implementation MyObjC
+ (NSInteger)baseValue {
    return MY_FW_PCH_OFFSET + my_fw_internal_bonus();
}
+ (NSInteger)roundTripThroughSwift {
    return [MyFwSwiftBridge doubledBase];
}
@end
"#,
    )
    .unwrap();

    // Dependent App target with its own `.pch`, Swift importing `MyFw`, and ObjC importing `MyFw`.
    fs::write(
        repo.join("MyApp/MyApp.pch"),
        "#ifdef __OBJC__\n#import <Foundation/Foundation.h>\n#define MY_APP_PCH_MAGIC 100\n#endif\n",
    )
    .unwrap();
    fs::write(
        repo.join("MyApp/Sources/AppBridge.h"),
        "#import <Foundation/Foundation.h>\nNSInteger app_objc_probe(void);\n",
    )
    .unwrap();
    fs::write(
        repo.join("MyApp/Sources/AppObjC.m"),
        r#"@import MyFw;
#import <MyFw/MyObjC.h>
#import <MyFw/MyFw-Swift.h>
#import "AppBridge.h"

NSInteger app_objc_probe(void) {
    return MY_APP_PCH_MAGIC + [MyObjC baseValue] + [MyObjC roundTripThroughSwift] + [MyFwSwiftBridge doubledBase];
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("MyApp/Sources/Main.swift"),
        r#"import Foundation
import MyFw

@main
struct MixedFwMain {
    static func main() {
        let a = myFwCombined()
        let b = MyObjC.baseValue()
        let c = app_objc_probe()
        precondition(a + b + c > 0)
    }
}
"#,
    )
    .unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F_FW_UMB = {isa = PBXFileReference; path = MyFw/Headers/MyFw.h; sourceTree = "<group>"; };
		F_FW_PUB = {isa = PBXFileReference; path = MyFw/Headers/MyObjC.h; sourceTree = "<group>"; };
		F_FW_PRIV = {isa = PBXFileReference; path = MyFw/Private/MyInternal.h; sourceTree = "<group>"; };
		F_FW_SW = {isa = PBXFileReference; path = MyFw/Sources/MyFwSwift.swift; sourceTree = "<group>"; };
		F_FW_M = {isa = PBXFileReference; path = MyFw/Sources/MyObjC.m; sourceTree = "<group>"; };
		F_FW_PROD = {isa = PBXFileReference; explicitFileType = wrapper.framework; path = MyFw.framework; sourceTree = BUILT_PRODUCTS_DIR; };

		F_APP_SW = {isa = PBXFileReference; path = MyApp/Sources/Main.swift; sourceTree = "<group>"; };
		F_APP_M = {isa = PBXFileReference; path = MyApp/Sources/AppObjC.m; sourceTree = "<group>"; };
		F_APP_BR = {isa = PBXFileReference; path = MyApp/Sources/AppBridge.h; sourceTree = "<group>"; };
		F_APP_PROD = {isa = PBXFileReference; explicitFileType = wrapper.application; path = MixedFwApp.app; sourceTree = BUILT_PRODUCTS_DIR; };

		BF_FW_UMB = {isa = PBXBuildFile; fileRef = F_FW_UMB; settings = { ATTRIBUTES = (Public, ); }; };
		BF_FW_PUB = {isa = PBXBuildFile; fileRef = F_FW_PUB; settings = { ATTRIBUTES = (Public, ); }; };
		BF_FW_PRIV = {isa = PBXBuildFile; fileRef = F_FW_PRIV; settings = { ATTRIBUTES = (Private, ); }; };
		BF_FW_SW = {isa = PBXBuildFile; fileRef = F_FW_SW; };
		BF_FW_M = {isa = PBXBuildFile; fileRef = F_FW_M; };

		BF_APP_SW = {isa = PBXBuildFile; fileRef = F_APP_SW; };
		BF_APP_M = {isa = PBXBuildFile; fileRef = F_APP_M; };
		BF_APP_LINK_FW = {isa = PBXBuildFile; fileRef = F_FW_PROD; };

		GRP = {
			isa = PBXGroup;
			children = (F_FW_UMB, F_FW_PUB, F_FW_PRIV, F_FW_SW, F_FW_M, F_APP_SW, F_APP_M, F_APP_BR);
			sourceTree = "<group>";
		};

		FW_HDRS = {isa = PBXHeadersBuildPhase; files = (BF_FW_UMB, BF_FW_PUB, BF_FW_PRIV); };
		FW_SRCS = {isa = PBXSourcesBuildPhase; files = (BF_FW_SW, BF_FW_M); };
		APP_SRCS = {isa = PBXSourcesBuildPhase; files = (BF_APP_SW, BF_APP_M); };
		APP_FWS = {isa = PBXFrameworksBuildPhase; files = (BF_APP_LINK_FW); };

		PROJ_CFG = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SWIFT_VERSION = 5.0;
				CLANG_ENABLE_MODULES = YES;
			};
		};
		PROJ_CL = {isa = XCConfigurationList; buildConfigurations = (PROJ_CFG); defaultConfigurationName = Debug; };

		FW_CFG = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				PRODUCT_NAME = MyFw;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.mixedfw.myfw;
				DEFINES_MODULE = YES;
				GCC_PREFIX_HEADER = MyFw/MyFw.pch;
				GENERATE_INFOPLIST_FILE = YES;
			};
		};
		FW_CL = {isa = XCConfigurationList; buildConfigurations = (FW_CFG); defaultConfigurationName = Debug; };

		APP_CFG = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				PRODUCT_NAME = MixedFwApp;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.mixedfw.app;
				GCC_PREFIX_HEADER = MyApp/MyApp.pch;
				SWIFT_OBJC_BRIDGING_HEADER = MyApp/Sources/AppBridge.h;
				GENERATE_INFOPLIST_FILE = YES;
			};
		};
		APP_CL = {isa = XCConfigurationList; buildConfigurations = (APP_CFG); defaultConfigurationName = Debug; };

		DEP_FW = {isa = PBXTargetDependency; target = TGT_FW; };

		TGT_FW = {
			isa = PBXNativeTarget;
			name = MyFw;
			productName = MyFw;
			productReference = F_FW_PROD;
			productType = "com.apple.product-type.framework";
			buildConfigurationList = FW_CL;
			buildPhases = (FW_HDRS, FW_SRCS);
		};
		TGT_APP = {
			isa = PBXNativeTarget;
			name = MixedFwApp;
			productName = MixedFwApp;
			productReference = F_APP_PROD;
			productType = "com.apple.product-type.application";
			buildConfigurationList = APP_CL;
			buildPhases = (APP_SRCS, APP_FWS);
			dependencies = (DEP_FW);
		};
		PROJ = {
			isa = PBXProject;
			buildConfigurationList = PROJ_CL;
			mainGroup = GRP;
			targets = (TGT_FW, TGT_APP);
		};
	};
	rootObject = PROJ;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();

    let mut opts = MacosDirectBuildOptions::new(&repo, &work_dir, &cache_dir);
    opts.platform = ApplePlatform::IosSimulator;

    // 1. Clean build: compiles mixed framework (Stage 1 + Stage 2) + dependent app with PCH & -fmodules.
    let res1 = build_macos_direct(&opts)
        .expect("clean build of mixed ObjC+Swift framework + dependent app must succeed");
    assert_eq!(res1.engine, "direct");
    assert!(res1.app_path.join("MixedFwApp").is_file());
    let embedded_fw = res1.app_path.join("Frameworks/MyFw.framework");
    assert!(embedded_fw.join("MyFw").is_file());
    assert!(
        !embedded_fw.join("Headers").exists()
            && !embedded_fw.join("PrivateHeaders").exists()
            && !embedded_fw.join("Modules").exists(),
        "runtime embedded framework must not be polluted with Headers/PrivateHeaders/Modules"
    );

    // 2. Warm no-change rebuild hits 100% cache.
    let res2 = build_macos_direct(&opts).expect("warm no-change rebuild must succeed");
    assert_eq!(
        res2.compiled_swift_targets, 0,
        "warm rebuild must not recompile Swift"
    );
    assert_eq!(res2.cas_misses, 0, "warm rebuild must have zero CAS misses");

    // 3. Edit framework public ObjC header -> invalidates framework Swift & ObjC + downstream App.
    fs::write(
        repo.join("MyFw/Headers/MyObjC.h"),
        r#"#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN
@interface MyObjC : NSObject
+ (NSInteger)baseValue;
+ (NSInteger)extraValue;
+ (NSInteger)roundTripThroughSwift;
@end
NS_ASSUME_NONNULL_END
"#,
    )
    .unwrap();
    fs::write(
        repo.join("MyFw/Sources/MyObjC.m"),
        r#"#import <MyFw/MyObjC.h>
#import <MyFw/MyInternal.h>
#import <MyFw/MyFw-Swift.h>

@implementation MyObjC
+ (NSInteger)baseValue {
    return MY_FW_PCH_OFFSET + my_fw_internal_bonus();
}
+ (NSInteger)extraValue {
    return 42;
}
+ (NSInteger)roundTripThroughSwift {
    return [MyFwSwiftBridge doubledBase];
}
@end
"#,
    )
    .unwrap();
    fs::write(
        repo.join("MyApp/Sources/Main.swift"),
        r#"import Foundation
import MyFw

@main
struct MixedFwMain {
    static func main() {
        let a = myFwCombined()
        let b = MyObjC.baseValue() + MyObjC.extraValue()
        let c = app_objc_probe()
        precondition(a + b + c > 0)
    }
}
"#,
    )
    .unwrap();
    let res3 = build_macos_direct(&opts)
        .expect("incremental rebuild after editing framework public header must succeed");
    assert!(
        res3.compiled_swift_targets >= 2,
        "editing MyFw public header + Main.swift must recompile both MyFw and MixedFwApp Swift targets, got {}",
        res3.compiled_swift_targets
    );

    // 4. Edit App `.pch` -> invalidates App ObjC `.o` cache and relinks without recompiling Swift.
    fs::write(
        repo.join("MyApp/MyApp.pch"),
        "#ifdef __OBJC__\n#import <Foundation/Foundation.h>\n#define MY_APP_PCH_MAGIC 200\n#endif\n",
    )
    .unwrap();
    let res4 = build_macos_direct(&opts)
        .expect("incremental rebuild after editing GCC_PREFIX_HEADER .pch must succeed");
    assert_eq!(
        res4.compiled_swift_targets, 0,
        "editing only App .pch must not recompile Swift targets"
    );
    assert!(
        res4.cas_misses >= 1,
        "editing App .pch must invalidate AppObjC.m clang object cache"
    );

    // 5. Verify `xcloom hot` on a Swift file inside the mixed framework compiles cleanly with
    //    `-import-underlying-module`.
    fs::write(
        repo.join("MyFw/Sources/MyFwSwift.swift"),
        r#"import Foundation

@objc public class MyFwSwiftBridge: NSObject {
    @objc public class func doubledBase() -> Int {
        return MyObjC.baseValue() * 3
    }
}

public func myFwCombined() -> Int {
    return MyObjC.baseValue() + MyFwSwiftBridge.doubledBase()
}
"#,
    )
    .unwrap();
    let hot = build_direct_hot_dylib(&DirectHotPatchOptions {
        run: Default::default(),
        work_dir: work_dir.clone(),
        file_path: repo.join("MyFw/Sources/MyFwSwift.swift"),
        scheme_or_target: None,
        platform: Some("ios-simulator".into()),
        out_dylib: None,
        developer_dir: None,
        team_id: String::new(),
        signing_material: SigningMaterial::AdHoc,
    })
    .expect("xcloom hot patch inside mixed ObjC+Swift framework must succeed");
    assert!(
        !hot.requires_full_rebuild,
        "body-only edit to @objc class func must not trigger full rebuild: {:?}",
        hot.rebuild_reason
    );
    assert!(!hot.hot_ready);
    assert_eq!(hot.non_hot_ready_targets, vec!["MyFw".to_string()]);
    assert!(hot.dylib_path.is_file());

    // 6. Negative checks on the non-hot-ready mixed framework: AST layout guard AND post-compile
    //    Mach-O binary ABI verifier must both fail closed with explicit reasons on `MyFwSwiftBridge`.
    fs::write(
        repo.join("MyFw/Sources/MyFwSwift.swift"),
        r#"import Foundation

@objc public class MyFwSwiftBridge: NSObject {
    @objc public class func doubledBase() -> Int {
        return MyObjC.baseValue() * 3
    }
    public func addedVtableMethod() -> Int {
        return 7
    }
}

public func myFwCombined() -> Int {
    return MyObjC.baseValue() + MyFwSwiftBridge.doubledBase()
}
"#,
    )
    .unwrap();
    let hot_vtable_add = build_direct_hot_dylib(&DirectHotPatchOptions {
        run: Default::default(),
        work_dir: work_dir.clone(),
        file_path: repo.join("MyFw/Sources/MyFwSwift.swift"),
        scheme_or_target: None,
        platform: Some("ios-simulator".into()),
        out_dylib: None,
        developer_dir: None,
        team_id: String::new(),
        signing_material: SigningMaterial::AdHoc,
    })
    .expect("vtable mutation must return structured DirectHotPatchResult");
    assert!(
        hot_vtable_add.requires_full_rebuild,
        "adding a non-final method on MyFwSwiftBridge must require full rebuild: {hot_vtable_add:?}"
    );
    let add_reason = hot_vtable_add.rebuild_reason.as_deref().unwrap_or("");
    assert!(
        add_reason.contains("XCLOOM-HOT-ABI-CHANGED")
            && add_reason.contains("vtable/witness method table changed")
            && add_reason.contains("_$s4MyFw0aB11SwiftBridgeC"),
        "expected binary ABI vtable guard reason naming MyFw.MyFwSwiftBridge, got: {add_reason}"
    );

    // Adding a retroactive protocol conformance bypasses the AST pre-guard and exercises the
    // post-compile Mach-O binary ABI verifier (`XCLOOM-HOT-ABI-CHANGED`) end to end.
    fs::write(
        repo.join("MyFw/Sources/MyFwSwift.swift"),
        r#"import Foundation

public protocol MyFwPlainMarker {}

@objc public class MyFwSwiftBridge: NSObject {
    @objc public class func doubledBase() -> Int {
        return MyObjC.baseValue() * 3
    }
}

extension MyFwSwiftBridge: MyFwPlainMarker {}

public func myFwCombined() -> Int {
    return MyObjC.baseValue() + MyFwSwiftBridge.doubledBase()
}
"#,
    )
    .unwrap();
    let hot_binary_abi = build_direct_hot_dylib(&DirectHotPatchOptions {
        run: Default::default(),
        work_dir: work_dir.clone(),
        file_path: repo.join("MyFw/Sources/MyFwSwift.swift"),
        scheme_or_target: None,
        platform: Some("ios-simulator".into()),
        out_dylib: None,
        developer_dir: None,
        team_id: String::new(),
        signing_material: SigningMaterial::AdHoc,
    })
    .expect("conformance addition must return structured DirectHotPatchResult");
    assert!(
        hot_binary_abi.requires_full_rebuild,
        "adding a protocol conformance on non-hot-ready MyFwSwiftBridge must require full rebuild: {hot_binary_abi:?}"
    );
    let bin_abi_reason = hot_binary_abi.rebuild_reason.as_deref().unwrap_or("");
    assert!(
        bin_abi_reason.contains("XCLOOM-HOT-ABI-CHANGED")
            && bin_abi_reason.contains("new protocol conformance added")
            && bin_abi_reason.contains("_$s4MyFw0aB11SwiftBridgeC"),
        "expected binary ABI conformance reason naming MyFw.MyFwSwiftBridge, got: {bin_abi_reason}"
    );

    fs::write(
        repo.join("MyFw/Sources/MyFwSwift.swift"),
        r#"import Foundation

@objc public class MyFwSwiftBridge: NSObject {
    public var extraStored: Int = 0
    @objc public class func doubledBase() -> Int {
        return MyObjC.baseValue() * 3
    }
}

public func myFwCombined() -> Int {
    return MyObjC.baseValue() + MyFwSwiftBridge.doubledBase()
}
"#,
    )
    .unwrap();
    let hot_prop_add = build_direct_hot_dylib(&DirectHotPatchOptions {
        run: Default::default(),
        work_dir: work_dir.clone(),
        file_path: repo.join("MyFw/Sources/MyFwSwift.swift"),
        scheme_or_target: None,
        platform: Some("ios-simulator".into()),
        out_dylib: None,
        developer_dir: None,
        team_id: String::new(),
        signing_material: SigningMaterial::AdHoc,
    })
    .expect("stored-property mutation must return structured DirectHotPatchResult");
    assert!(
        hot_prop_add.requires_full_rebuild,
        "adding a stored property on MyFwSwiftBridge must require full rebuild: {hot_prop_add:?}"
    );
    let prop_reason = hot_prop_add.rebuild_reason.as_deref().unwrap_or("");
    assert!(
        prop_reason.contains("XCLOOM-HOT-ABI-CHANGED")
            && prop_reason.contains("stored layout/cases changed")
            && prop_reason.contains("_$s4MyFw0aB11SwiftBridgeC"),
        "expected binary ABI stored-property reason naming MyFw.MyFwSwiftBridge, got: {prop_reason}"
    );

    // 7. Rebuild with `hot_ready = true` (`-enable-implicit-dynamic` on both `MyFw` and `MixedFwApp`)
    //    and verify body-only edits hot-patch cleanly with `hot_ready == true`, while real vtable,
    //    stored-property, and binary conformance mutations still fail closed.
    fs::write(
        repo.join("MyFw/Sources/MyFwSwift.swift"),
        r#"import Foundation

@objc public class MyFwSwiftBridge: NSObject {
    @objc public class func doubledBase() -> Int {
        return MyObjC.baseValue() * 2
    }
    public func swiftFirst() -> Int { 1 }
    public func swiftSecond() -> Int { 2 }
}

public func myFwCombined() -> Int {
    return MyObjC.baseValue() + MyFwSwiftBridge.doubledBase()
}
"#,
    )
    .unwrap();
    let mut hot_ready_opts = opts.clone();
    hot_ready_opts.hot_ready = true;
    build_macos_direct(&hot_ready_opts)
        .expect("hot-ready rebuild of mixed ObjC+Swift framework + app must succeed");

    fs::write(
        repo.join("MyFw/Sources/MyFwSwift.swift"),
        r#"import Foundation

@objc public class MyFwSwiftBridge: NSObject {
    @objc public class func doubledBase() -> Int {
        return MyObjC.baseValue() * 4
    }
    public func swiftFirst() -> Int { 10 }
    public func swiftSecond() -> Int { 2 }
}

public func myFwCombined() -> Int {
    return MyObjC.baseValue() + MyFwSwiftBridge.doubledBase()
}
"#,
    )
    .unwrap();
    let hot_ready_patch = build_direct_hot_dylib(&DirectHotPatchOptions {
        run: Default::default(),
        work_dir: work_dir.clone(),
        file_path: repo.join("MyFw/Sources/MyFwSwift.swift"),
        scheme_or_target: None,
        platform: Some("ios-simulator".into()),
        out_dylib: None,
        developer_dir: None,
        team_id: String::new(),
        signing_material: SigningMaterial::AdHoc,
    })
    .expect("hot-ready patch inside mixed ObjC+Swift framework must succeed");
    assert!(
        !hot_ready_patch.requires_full_rebuild,
        "hot-ready body-only edit must not trigger full rebuild: {:?}",
        hot_ready_patch.rebuild_reason
    );
    assert!(
        hot_ready_patch.hot_ready && hot_ready_patch.non_hot_ready_targets.is_empty(),
        "hot-ready framework patch must report hot_ready=true with no non_hot_ready_targets: {hot_ready_patch:?}"
    );
    assert!(hot_ready_patch.dylib_path.is_file());

    // Reordering non-final Swift vtable methods on `MyFwSwiftBridge` must fail closed.
    fs::write(
        repo.join("MyFw/Sources/MyFwSwift.swift"),
        r#"import Foundation

@objc public class MyFwSwiftBridge: NSObject {
    @objc public class func doubledBase() -> Int {
        return MyObjC.baseValue() * 4
    }
    public func swiftSecond() -> Int { 2 }
    public func swiftFirst() -> Int { 10 }
}

public func myFwCombined() -> Int {
    return MyObjC.baseValue() + MyFwSwiftBridge.doubledBase()
}
"#,
    )
    .unwrap();
    let hot_ready_vtable_swap = build_direct_hot_dylib(&DirectHotPatchOptions {
        run: Default::default(),
        work_dir: work_dir.clone(),
        file_path: repo.join("MyFw/Sources/MyFwSwift.swift"),
        scheme_or_target: None,
        platform: Some("ios-simulator".into()),
        out_dylib: None,
        developer_dir: None,
        team_id: String::new(),
        signing_material: SigningMaterial::AdHoc,
    })
    .expect("vtable reorder on hot-ready framework must return structured result");
    assert!(
        hot_ready_vtable_swap.requires_full_rebuild,
        "reordering Swift vtable methods on hot-ready MyFwSwiftBridge must require full rebuild: {hot_ready_vtable_swap:?}"
    );
    let swap_reason = hot_ready_vtable_swap
        .rebuild_reason
        .as_deref()
        .unwrap_or("");
    assert!(
        swap_reason.contains("XCLOOM-HOT-ABI-CHANGED")
            && swap_reason.contains("vtable/witness method table changed")
            && swap_reason.contains("_$s4MyFw0aB11SwiftBridgeC"),
        "expected binary ABI vtable reorder reason naming MyFw.MyFwSwiftBridge, got: {swap_reason}"
    );

    // Adding a stored property on hot-ready `MyFwSwiftBridge` must fail closed.
    fs::write(
        repo.join("MyFw/Sources/MyFwSwift.swift"),
        r#"import Foundation

@objc public class MyFwSwiftBridge: NSObject {
    public var extraStored: Int = 0
    @objc public class func doubledBase() -> Int {
        return MyObjC.baseValue() * 4
    }
    public func swiftFirst() -> Int { 10 }
    public func swiftSecond() -> Int { 2 }
}

public func myFwCombined() -> Int {
    return MyObjC.baseValue() + MyFwSwiftBridge.doubledBase()
}
"#,
    )
    .unwrap();
    let hot_ready_prop_add = build_direct_hot_dylib(&DirectHotPatchOptions {
        run: Default::default(),
        work_dir: work_dir.clone(),
        file_path: repo.join("MyFw/Sources/MyFwSwift.swift"),
        scheme_or_target: None,
        platform: Some("ios-simulator".into()),
        out_dylib: None,
        developer_dir: None,
        team_id: String::new(),
        signing_material: SigningMaterial::AdHoc,
    })
    .expect("stored-property addition on hot-ready framework must return structured result");
    assert!(
        hot_ready_prop_add.requires_full_rebuild,
        "adding a stored property on hot-ready MyFwSwiftBridge must require full rebuild: {hot_ready_prop_add:?}"
    );
    let ready_prop_reason = hot_ready_prop_add.rebuild_reason.as_deref().unwrap_or("");
    assert!(
        ready_prop_reason.contains("XCLOOM-HOT-ABI-CHANGED")
            && ready_prop_reason.contains("stored layout/cases changed")
            && ready_prop_reason.contains("_$s4MyFw0aB11SwiftBridgeC"),
        "expected hot-ready binary ABI stored-property reason naming MyFw.MyFwSwiftBridge, got: {ready_prop_reason}"
    );

    // Adding a retroactive protocol conformance bypasses the AST pre-guard and exercises the
    // post-compile binary ABI verifier (`XCLOOM-HOT-ABI-CHANGED`) on the hot-ready framework.
    fs::write(
        repo.join("MyFw/Sources/MyFwSwift.swift"),
        r#"import Foundation

public protocol MyFwHotMarker {}

@objc public class MyFwSwiftBridge: NSObject {
    @objc public class func doubledBase() -> Int {
        return MyObjC.baseValue() * 4
    }
    public func swiftFirst() -> Int { 10 }
    public func swiftSecond() -> Int { 2 }
}

extension MyFwSwiftBridge: MyFwHotMarker {}

public func myFwCombined() -> Int {
    return MyObjC.baseValue() + MyFwSwiftBridge.doubledBase()
}
"#,
    )
    .unwrap();
    let hot_ready_binary_abi = build_direct_hot_dylib(&DirectHotPatchOptions {
        run: Default::default(),
        work_dir: work_dir.clone(),
        file_path: repo.join("MyFw/Sources/MyFwSwift.swift"),
        scheme_or_target: None,
        platform: Some("ios-simulator".into()),
        out_dylib: None,
        developer_dir: None,
        team_id: String::new(),
        signing_material: SigningMaterial::AdHoc,
    })
    .expect("conformance addition on hot-ready framework must return structured result");
    assert!(
        hot_ready_binary_abi.requires_full_rebuild,
        "adding a protocol conformance on hot-ready MyFwSwiftBridge must require full rebuild: {hot_ready_binary_abi:?}"
    );
    let ready_bin_reason = hot_ready_binary_abi.rebuild_reason.as_deref().unwrap_or("");
    assert!(
        ready_bin_reason.contains("XCLOOM-HOT-ABI-CHANGED")
            && ready_bin_reason.contains("new protocol conformance added")
            && ready_bin_reason.contains("_$s4MyFw0aB11SwiftBridgeC"),
        "expected hot-ready binary ABI conformance reason naming MyFw.MyFwSwiftBridge, got: {ready_bin_reason}"
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn direct_macos_parallel_dependents_of_mixed_objc_swift_framework_oracle() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("ParallelDepsApp");
    let xp = repo.join("ParallelDepsApp.xcodeproj");
    let work_dir = td.path().join("work");
    let cache_dir = td.path().join("cache");

    fs::create_dir_all(&xp).unwrap();
    fs::create_dir_all(repo.join("SharedFw/Headers")).unwrap();
    fs::create_dir_all(repo.join("SharedFw/Sources")).unwrap();
    fs::create_dir_all(repo.join("FeatureAFw/Sources")).unwrap();
    fs::create_dir_all(repo.join("FeatureBFw/Sources")).unwrap();
    fs::create_dir_all(repo.join("HostApp/Sources")).unwrap();

    // Shared mixed ObjC + Swift framework (`DEFINES_MODULE = YES`)
    fs::write(
        repo.join("SharedFw/Headers/SharedFw.h"),
        "#import <Foundation/Foundation.h>\n#import <SharedFw/SharedObjC.h>\n",
    )
    .unwrap();
    fs::write(
        repo.join("SharedFw/Headers/SharedObjC.h"),
        r#"#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN
@interface SharedObjC : NSObject
+ (NSInteger)seedValue;
@end
NS_ASSUME_NONNULL_END
"#,
    )
    .unwrap();
    fs::write(
        repo.join("SharedFw/Sources/SharedSwift.swift"),
        r#"import Foundation

@objc public class SharedSwiftHelper: NSObject {
    @objc public class func scaledSeed() -> Int {
        return SharedObjC.seedValue() * 3
    }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("SharedFw/Sources/SharedObjC.m"),
        r#"#import <SharedFw/SharedObjC.h>
#import <SharedFw/SharedFw-Swift.h>

@implementation SharedObjC
+ (NSInteger)seedValue {
    return 7;
}
@end
"#,
    )
    .unwrap();

    // Parallel dependent 1: `FeatureAFw` (multiple Swift files to exercise `-incremental` + ObjC `@import SharedFw;`)
    fs::write(
        repo.join("FeatureAFw/Sources/FeatureA1.swift"),
        r#"import Foundation
import SharedFw

public func featureAValue() -> Int {
    return SharedObjC.seedValue() + SharedSwiftHelper.scaledSeed() + featureABonus()
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("FeatureAFw/Sources/FeatureA2.swift"),
        "public func featureABonus() -> Int { return 11 }\n",
    )
    .unwrap();
    fs::write(
        repo.join("FeatureAFw/Sources/FeatureAObjC.m"),
        r#"@import SharedFw;
#import <SharedFw/SharedFw-Swift.h>

NSInteger feature_a_objc(void) {
    return [SharedObjC seedValue] + [SharedSwiftHelper scaledSeed];
}
"#,
    )
    .unwrap();

    // Parallel dependent 2: `FeatureBFw` (compiles in the SAME wave as `FeatureAFw`!)
    fs::write(
        repo.join("FeatureBFw/Sources/FeatureB1.swift"),
        r#"import Foundation
import SharedFw

public func featureBValue() -> Int {
    return SharedObjC.seedValue() + SharedSwiftHelper.scaledSeed() + featureBBonus()
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("FeatureBFw/Sources/FeatureB2.swift"),
        "public func featureBBonus() -> Int { return 13 }\n",
    )
    .unwrap();
    fs::write(
        repo.join("FeatureBFw/Sources/FeatureBObjC.m"),
        r#"@import SharedFw;
#import <SharedFw/SharedFw-Swift.h>

NSInteger feature_b_objc(void) {
    return [SharedObjC seedValue] + [SharedSwiftHelper scaledSeed];
}
"#,
    )
    .unwrap();

    // Host App depending on both parallel feature frameworks + SharedFw
    fs::write(
        repo.join("HostApp/Sources/Main.swift"),
        r#"import Foundation
import SharedFw
import FeatureAFw
import FeatureBFw

@main
struct ParallelHostMain {
    static func main() {
        precondition(featureAValue() + featureBValue() + SharedObjC.seedValue() > 0)
    }
}
"#,
    )
    .unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F_SH_UMB = {isa = PBXFileReference; path = SharedFw/Headers/SharedFw.h; sourceTree = "<group>"; };
		F_SH_PUB = {isa = PBXFileReference; path = SharedFw/Headers/SharedObjC.h; sourceTree = "<group>"; };
		F_SH_SW = {isa = PBXFileReference; path = SharedFw/Sources/SharedSwift.swift; sourceTree = "<group>"; };
		F_SH_M = {isa = PBXFileReference; path = SharedFw/Sources/SharedObjC.m; sourceTree = "<group>"; };
		F_SH_PROD = {isa = PBXFileReference; explicitFileType = wrapper.framework; path = SharedFw.framework; sourceTree = BUILT_PRODUCTS_DIR; };

		F_FA_1 = {isa = PBXFileReference; path = FeatureAFw/Sources/FeatureA1.swift; sourceTree = "<group>"; };
		F_FA_2 = {isa = PBXFileReference; path = FeatureAFw/Sources/FeatureA2.swift; sourceTree = "<group>"; };
		F_FA_M = {isa = PBXFileReference; path = FeatureAFw/Sources/FeatureAObjC.m; sourceTree = "<group>"; };
		F_FA_PROD = {isa = PBXFileReference; explicitFileType = wrapper.framework; path = FeatureAFw.framework; sourceTree = BUILT_PRODUCTS_DIR; };

		F_FB_1 = {isa = PBXFileReference; path = FeatureBFw/Sources/FeatureB1.swift; sourceTree = "<group>"; };
		F_FB_2 = {isa = PBXFileReference; path = FeatureBFw/Sources/FeatureB2.swift; sourceTree = "<group>"; };
		F_FB_M = {isa = PBXFileReference; path = FeatureBFw/Sources/FeatureBObjC.m; sourceTree = "<group>"; };
		F_FB_PROD = {isa = PBXFileReference; explicitFileType = wrapper.framework; path = FeatureBFw.framework; sourceTree = BUILT_PRODUCTS_DIR; };

		F_APP_SW = {isa = PBXFileReference; path = HostApp/Sources/Main.swift; sourceTree = "<group>"; };
		F_APP_PROD = {isa = PBXFileReference; explicitFileType = wrapper.application; path = ParallelDepsApp.app; sourceTree = BUILT_PRODUCTS_DIR; };

		BF_SH_UMB = {isa = PBXBuildFile; fileRef = F_SH_UMB; settings = { ATTRIBUTES = (Public, ); }; };
		BF_SH_PUB = {isa = PBXBuildFile; fileRef = F_SH_PUB; settings = { ATTRIBUTES = (Public, ); }; };
		BF_SH_SW = {isa = PBXBuildFile; fileRef = F_SH_SW; };
		BF_SH_M = {isa = PBXBuildFile; fileRef = F_SH_M; };

		BF_FA_1 = {isa = PBXBuildFile; fileRef = F_FA_1; };
		BF_FA_2 = {isa = PBXBuildFile; fileRef = F_FA_2; };
		BF_FA_M = {isa = PBXBuildFile; fileRef = F_FA_M; };
		BF_FA_SH = {isa = PBXBuildFile; fileRef = F_SH_PROD; };

		BF_FB_1 = {isa = PBXBuildFile; fileRef = F_FB_1; };
		BF_FB_2 = {isa = PBXBuildFile; fileRef = F_FB_2; };
		BF_FB_M = {isa = PBXBuildFile; fileRef = F_FB_M; };
		BF_FB_SH = {isa = PBXBuildFile; fileRef = F_SH_PROD; };

		BF_APP_SW = {isa = PBXBuildFile; fileRef = F_APP_SW; };
		BF_APP_SH = {isa = PBXBuildFile; fileRef = F_SH_PROD; };
		BF_APP_FA = {isa = PBXBuildFile; fileRef = F_FA_PROD; };
		BF_APP_FB = {isa = PBXBuildFile; fileRef = F_FB_PROD; };

		GRP = {
			isa = PBXGroup;
			children = (F_SH_UMB, F_SH_PUB, F_SH_SW, F_SH_M, F_FA_1, F_FA_2, F_FA_M, F_FB_1, F_FB_2, F_FB_M, F_APP_SW);
			sourceTree = "<group>";
		};

		SH_HDRS = {isa = PBXHeadersBuildPhase; files = (BF_SH_UMB, BF_SH_PUB); };
		SH_SRCS = {isa = PBXSourcesBuildPhase; files = (BF_SH_SW, BF_SH_M); };

		FA_SRCS = {isa = PBXSourcesBuildPhase; files = (BF_FA_1, BF_FA_2, BF_FA_M); };
		FA_FWS = {isa = PBXFrameworksBuildPhase; files = (BF_FA_SH); };

		FB_SRCS = {isa = PBXSourcesBuildPhase; files = (BF_FB_1, BF_FB_2, BF_FB_M); };
		FB_FWS = {isa = PBXFrameworksBuildPhase; files = (BF_FB_SH); };

		APP_SRCS = {isa = PBXSourcesBuildPhase; files = (BF_APP_SW); };
		APP_FWS = {isa = PBXFrameworksBuildPhase; files = (BF_APP_SH, BF_APP_FA, BF_APP_FB); };

		PROJ_CFG = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SWIFT_VERSION = 5.0;
				CLANG_ENABLE_MODULES = YES;
			};
		};
		PROJ_CL = {isa = XCConfigurationList; buildConfigurations = (PROJ_CFG); defaultConfigurationName = Debug; };

		SH_CFG = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				PRODUCT_NAME = SharedFw;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.paralleldeps.sharedfw;
				DEFINES_MODULE = YES;
				GENERATE_INFOPLIST_FILE = YES;
			};
		};
		SH_CL = {isa = XCConfigurationList; buildConfigurations = (SH_CFG); defaultConfigurationName = Debug; };

		FA_CFG = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				PRODUCT_NAME = FeatureAFw;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.paralleldeps.featurea;
				DEFINES_MODULE = YES;
				GENERATE_INFOPLIST_FILE = YES;
			};
		};
		FA_CL = {isa = XCConfigurationList; buildConfigurations = (FA_CFG); defaultConfigurationName = Debug; };

		FB_CFG = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				PRODUCT_NAME = FeatureBFw;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.paralleldeps.featureb;
				DEFINES_MODULE = YES;
				GENERATE_INFOPLIST_FILE = YES;
			};
		};
		FB_CL = {isa = XCConfigurationList; buildConfigurations = (FB_CFG); defaultConfigurationName = Debug; };

		APP_CFG = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				PRODUCT_NAME = ParallelDepsApp;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.paralleldeps.app;
				GENERATE_INFOPLIST_FILE = YES;
			};
		};
		APP_CL = {isa = XCConfigurationList; buildConfigurations = (APP_CFG); defaultConfigurationName = Debug; };

		DEP_SH = {isa = PBXTargetDependency; target = TGT_SH; };
		DEP_FA = {isa = PBXTargetDependency; target = TGT_FA; };
		DEP_FB = {isa = PBXTargetDependency; target = TGT_FB; };

		TGT_SH = {
			isa = PBXNativeTarget;
			name = SharedFw;
			productName = SharedFw;
			productReference = F_SH_PROD;
			productType = "com.apple.product-type.framework";
			buildConfigurationList = SH_CL;
			buildPhases = (SH_HDRS, SH_SRCS);
		};
		TGT_FA = {
			isa = PBXNativeTarget;
			name = FeatureAFw;
			productName = FeatureAFw;
			productReference = F_FA_PROD;
			productType = "com.apple.product-type.framework";
			buildConfigurationList = FA_CL;
			buildPhases = (FA_SRCS, FA_FWS);
			dependencies = (DEP_SH);
		};
		TGT_FB = {
			isa = PBXNativeTarget;
			name = FeatureBFw;
			productName = FeatureBFw;
			productReference = F_FB_PROD;
			productType = "com.apple.product-type.framework";
			buildConfigurationList = FB_CL;
			buildPhases = (FB_SRCS, FB_FWS);
			dependencies = (DEP_SH);
		};
		TGT_APP = {
			isa = PBXNativeTarget;
			name = ParallelDepsApp;
			productName = ParallelDepsApp;
			productReference = F_APP_PROD;
			productType = "com.apple.product-type.application";
			buildConfigurationList = APP_CL;
			buildPhases = (APP_SRCS, APP_FWS);
			dependencies = (DEP_SH, DEP_FA, DEP_FB);
		};
		PROJ = {
			isa = PBXProject;
			buildConfigurationList = PROJ_CL;
			mainGroup = GRP;
			targets = (TGT_SH, TGT_FA, TGT_FB, TGT_APP);
		};
	};
	rootObject = PROJ;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();

    let mut opts = MacosDirectBuildOptions::new(&repo, &work_dir, &cache_dir);
    opts.platform = ApplePlatform::IosSimulator;

    // 1. Clean build: SharedFw (wave 0), then FeatureAFw & FeatureBFw in PARALLEL (wave 1), then HostApp.
    let res1 = build_macos_direct(&opts).expect(
        "clean build with two parallel dependents of mixed ObjC+Swift framework must succeed",
    );
    assert_eq!(res1.engine, "direct");
    assert!(res1.app_path.join("ParallelDepsApp").is_file());
    assert!(res1
        .app_path
        .join("Frameworks/SharedFw.framework/SharedFw")
        .is_file());
    assert!(res1
        .app_path
        .join("Frameworks/FeatureAFw.framework/FeatureAFw")
        .is_file());
    assert!(res1
        .app_path
        .join("Frameworks/FeatureBFw.framework/FeatureBFw")
        .is_file());

    let shared_mm = work_dir
        .join("targets")
        .join(opts.platform.products_dir_name(&opts.configuration))
        .join("SharedFw/fw-export/SharedFw.framework/Modules/module.modulemap");
    assert!(
        shared_mm.is_file(),
        "expected staged SharedFw fw-export modulemap at {}",
        shared_mm.display()
    );
    let mm_mtime_after_clean = fs::metadata(&shared_mm).unwrap().modified().unwrap();

    // 2. Warm no-change rebuild hits 100% cache.
    let res2 = build_macos_direct(&opts).expect("warm rebuild must succeed");
    assert_eq!(res2.compiled_swift_targets, 0);
    assert_eq!(res2.cas_misses, 0);

    // 3. Edit SharedFw's public ObjC header -> SharedFw rebuilds, then FeatureAFw and FeatureBFw
    //    compile IN PARALLEL against SharedFw's shared PCM cache WITHOUT mutating SharedFw's
    //    module.modulemap mtime!
    fs::write(
        repo.join("SharedFw/Headers/SharedObjC.h"),
        r#"#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN
@interface SharedObjC : NSObject
+ (NSInteger)seedValue;
+ (NSInteger)extraSeedValue;
@end
NS_ASSUME_NONNULL_END
"#,
    )
    .unwrap();
    fs::write(
        repo.join("SharedFw/Sources/SharedObjC.m"),
        r#"#import <SharedFw/SharedObjC.h>
#import <SharedFw/SharedFw-Swift.h>

@implementation SharedObjC
+ (NSInteger)seedValue {
    return 9;
}
+ (NSInteger)extraSeedValue {
    return 19;
}
@end
"#,
    )
    .unwrap();
    fs::write(
        repo.join("FeatureAFw/Sources/FeatureA1.swift"),
        r#"import Foundation
import SharedFw

public func featureAValue() -> Int {
    return SharedObjC.seedValue() + SharedObjC.extraSeedValue() + SharedSwiftHelper.scaledSeed() + featureABonus()
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("FeatureBFw/Sources/FeatureB1.swift"),
        r#"import Foundation
import SharedFw

public func featureBValue() -> Int {
    return SharedObjC.seedValue() + SharedObjC.extraSeedValue() + SharedSwiftHelper.scaledSeed() + featureBBonus()
}
"#,
    )
    .unwrap();

    let res3 = build_macos_direct(&opts)
        .expect("parallel incremental rebuild of two dependents after SharedFw header edit must succeed with clean PCMs");
    assert!(
        res3.compiled_swift_targets >= 3,
        "expected SharedFw + FeatureAFw + FeatureBFw to recompile Swift, got {}",
        res3.compiled_swift_targets
    );
    // SharedFw's modulemap content did not change, so neither SharedFw nor its parallel dependents
    // should have mutated its mtime!
    let mm_mtime_after_edit = fs::metadata(&shared_mm).unwrap().modified().unwrap();
    assert_eq!(
        mm_mtime_after_edit, mm_mtime_after_clean,
        "dependents must NEVER mutate another target's staged module.modulemap mtime"
    );

    // 4. Edit only FeatureAFw -> rebuilds only FeatureAFw (+ relinks HostApp), leaving SharedFw's
    //    modulemap mtime untouched.
    fs::write(
        repo.join("FeatureAFw/Sources/FeatureA2.swift"),
        "public func featureABonus() -> Int { return 22 }\n",
    )
    .unwrap();
    let res4 =
        build_macos_direct(&opts).expect("single-dependent incremental edit must succeed cleanly");
    assert!(res4.compiled_swift_targets >= 1);
    assert_eq!(
        fs::metadata(&shared_mm).unwrap().modified().unwrap(),
        mm_mtime_after_clean,
        "dependent edit must never touch SharedFw module.modulemap mtime"
    );
}

#[test]
fn untrusted_compiler_flag_paths_rejected_by_direct_macos_policy() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let work = td.path().join("work");
    let outside = td.path().join("outside");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let untrusted_policy = crate::flag_policy::FlagPathPolicy {
        base_dir: repo.clone(),
        read_roots: vec![repo.clone()],
        write_roots: vec![work.clone()],
        trusted: false,
    };

    // Escaping `-I` read outside source root must be rejected for Clang & Swift.
    let bad_c = vec![format!("-I{}", outside.display())];
    assert!(validate_direct_flags_with_policy(
        &bad_c,
        crate::flag_policy::FlagDialect::Clang,
        &repo,
        Some(&untrusted_policy),
        "OTHER_CFLAGS"
    )
    .is_err());

    let bad_swift = vec![
        "-emit-dependencies-path".to_string(),
        outside.join("leak.d").display().to_string(),
    ];
    assert!(validate_direct_flags_with_policy(
        &bad_swift,
        crate::flag_policy::FlagDialect::Swift,
        &repo,
        Some(&untrusted_policy),
        "OTHER_SWIFT_FLAGS"
    )
    .is_err());

    // Linker escaping `-L` or tool-override `-lto_library` must be rejected.
    let bad_ld = vec![
        "-lto_library".to_string(),
        outside.join("evil.dylib").display().to_string(),
    ];
    assert!(validate_direct_flags_with_policy(
        &bad_ld,
        crate::flag_policy::FlagDialect::Linker,
        &repo,
        Some(&untrusted_policy),
        "OTHER_LDFLAGS"
    )
    .is_err());

    // Benign in-repo `-I` and `-D` remain allowed.
    let ok_c = vec!["-DFOO=1".to_string(), format!("-I{}", repo.display())];
    validate_direct_flags_with_policy(
        &ok_c,
        crate::flag_policy::FlagDialect::Clang,
        &repo,
        Some(&untrusted_policy),
        "OTHER_CFLAGS",
    )
    .unwrap();
}

#[test]
fn synthesized_c_modulemap_excluded_from_cas_and_regenerated_for_new_worktree() {
    let td = tempfile::tempdir().unwrap();
    let wt_a = td.path().join("worktree-alpha");
    let wt_b = td.path().join("worktree-beta");
    let hdr_a = wt_a.join("Sources/CLib/include");
    let hdr_b = wt_b.join("Sources/CLib/include");
    fs::create_dir_all(&hdr_a).unwrap();
    fs::create_dir_all(&hdr_b).unwrap();
    fs::write(hdr_a.join("clib.h"), b"int clib_val(void);\n").unwrap();
    fs::write(hdr_b.join("clib.h"), b"int clib_val(void);\n").unwrap();

    // Worktree A synthesizes `module.modulemap` in out_a and commits to CAS excluding it.
    let out_a = td.path().join("out-a");
    fs::create_dir_all(&out_a).unwrap();
    let mm_a = crate::spm_macros::ensure_or_synthesize_c_modulemap("CLib", &hdr_a, &out_a).unwrap();
    assert!(fs::read_to_string(&mm_a)
        .unwrap()
        .contains("worktree-alpha"));
    fs::write(out_a.join("libCLib.a"), b"!<arch>\n").unwrap();

    let meta = CachedSpmTargetMeta {
        key: "deadbeef".into(),
        module_name: "CLib".into(),
        has_archive: true,
        has_swiftmodule: false,
        modulemap_rel: None,
        synthesized_modulemap: true,
        resource_bundle_name: None,
        has_cxx: false,
        has_objc: false,
        archive_digest: None,
        swiftmodule_digest: None,
        abi_pruned: false,
        diagnostics: Vec::new(),
    };
    fs::write(
        out_a.join("spm-meta.json"),
        serde_json::to_string(&meta).unwrap(),
    )
    .unwrap();

    let cas_entry = td.path().join("global-cas/spm-mod/deadbeef");
    atomic_commit_dir_to_cas_excluding(
        &out_a,
        &cas_entry,
        &["module.modulemap"],
        PublishMeta::default(),
    )
    .unwrap();
    assert!(
        !cas_entry.join("module.modulemap").exists(),
        "synthesized module.modulemap with machine-local umbrella path must NOT be committed to CAS"
    );

    // Worktree B restores from CAS and calls `spm_artifact_from_dir` with Worktree B's spec.
    let out_b = td.path().join("out-b");
    xcloom_core::fs_clone::clone_or_copy_entry(&cas_entry, &out_b).unwrap();
    let spec_b = crate::spm_graph::ResolvedSpmTarget {
        key: "pkg::CLib".into(),
        package_name: "Pkg".into(),
        package_identity: "pkg".into(),
        package_root: wt_b.clone(),
        name: "CLib".into(),
        module_name: "CLib".into(),
        target_type: crate::spm_graph::SpmTargetType::Regular,
        target_dir: wt_b.join("Sources/CLib"),
        sources: Vec::new(),
        public_headers_dir: Some(hdr_b.clone()),
        header_search_dirs: Vec::new(),
        resources: Vec::new(),
        copy_resources: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        dependency_keys: Vec::new(),
        has_unrepresented_host_deps: false,
        swift_flags: Vec::new(),
        c_flags: Vec::new(),
        cxx_flags: Vec::new(),
        linker_frameworks: Vec::new(),
        linker_libraries: Vec::new(),
        swift_language_mode: "5".into(),
        deployment_target: None,
        package_access: true,
        c_language_standard: None,
        cxx_language_standard: None,
        binary_xcframework_path: None,
        system_modulemap_path: None,
        plugin_usages: Vec::new(),
    };
    let cache_dir = td.path().join("cas-cache");
    let art_b = spm_artifact_from_dir(
        &out_b,
        &cache_dir,
        &meta,
        &spec_b,
        SpmArtifactExtras {
            macro_plugins: Vec::new(),
            xcframeworks: Vec::new(),
            linker_frameworks: Vec::new(),
            linker_libraries: Vec::new(),
            hot_entry: None,
        },
    )
    .unwrap();
    let mm_b_path = art_b.modulemap_path.expect("regenerated modulemap path");
    let mm_b_text = fs::read_to_string(&mm_b_path).unwrap();
    assert!(
        mm_b_text.contains("worktree-beta"),
        "expected regenerated module.modulemap to point to worktree-beta, got:\n{mm_b_text}"
    );
    assert!(
        !mm_b_text.contains("worktree-alpha"),
        "regenerated module.modulemap must not reference old worktree-alpha:\n{mm_b_text}"
    );
}

#[test]
fn synthesized_c_modulemap_downstream_cas_keys_match_across_worktrees() {
    let td = tempfile::tempdir().unwrap();
    let wt_a = td.path().join("wt-a");
    let wt_b = td.path().join("worktree-beta-much-longer-directory-name");
    let hdr_a = wt_a.join("Sources/CLib/include");
    let hdr_b = wt_b.join("Sources/CLib/include");
    let swift_a = wt_a.join("Sources/App/Main.swift");
    let swift_b = wt_b.join("Sources/App/Main.swift");
    fs::create_dir_all(&hdr_a).unwrap();
    fs::create_dir_all(&hdr_b).unwrap();
    fs::create_dir_all(swift_a.parent().unwrap()).unwrap();
    fs::create_dir_all(swift_b.parent().unwrap()).unwrap();
    fs::write(hdr_a.join("clib.h"), b"int clib_v1(void);\n").unwrap();
    fs::write(hdr_b.join("clib.h"), b"int clib_v1(void);\n").unwrap();
    fs::write(&swift_a, b"import CLib\nlet x = clib_v1()\n").unwrap();
    fs::write(&swift_b, b"import CLib\nlet x = clib_v1()\n").unwrap();

    let out_a = td.path().join("out-a");
    let out_b = td.path().join("out-b-different-len");
    let mm_a = crate::spm_macros::ensure_or_synthesize_c_modulemap("CLib", &hdr_a, &out_a).unwrap();
    let mm_b = crate::spm_macros::ensure_or_synthesize_c_modulemap("CLib", &hdr_b, &out_b).unwrap();
    assert_ne!(
        fs::read(&mm_a).unwrap(),
        fs::read(&mm_b).unwrap(),
        "raw synthesized modulemaps differ because they embed different worktree paths"
    );

    let stat_cache = crate::spm_graph::StatHashCache::load(td.path());
    let hdr_dir_cache = std::sync::Mutex::new(BTreeMap::new());
    let tc_domain = [0x42u8; 32];
    let dummy_tc = synthetic_test_toolchain(td.path(), None);
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &dummy_tc,
        tc_domain: Some(&tc_domain),
        cache_dir: td.path(),
        global_cache_dir: None,
        shared_module_cache: td.path(),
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

    // 1. Downstream Swift SPM target (`compute_spm_target_cache_key`) matches across worktrees.
    let make_spm_spec = |root: &Path, sw: &Path| crate::spm_graph::ResolvedSpmTarget {
        key: "pkg::App".into(),
        package_name: "Pkg".into(),
        package_identity: "pkg".into(),
        package_root: root.to_path_buf(),
        name: "App".into(),
        module_name: "App".into(),
        target_type: crate::spm_graph::SpmTargetType::Regular,
        target_dir: root.join("Sources/App"),
        sources: vec![crate::pbxproj_build::PbxSourceFile {
            path: sw.to_path_buf(),
            language: crate::pbxproj_build::SourceLanguage::Swift,
            compiler_flags: Vec::new(),
        }],
        public_headers_dir: None,
        header_search_dirs: Vec::new(),
        resources: Vec::new(),
        copy_resources: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        dependency_keys: vec!["pkg::CLib".into()],
        has_unrepresented_host_deps: false,
        swift_flags: Vec::new(),
        c_flags: Vec::new(),
        cxx_flags: Vec::new(),
        linker_frameworks: Vec::new(),
        linker_libraries: Vec::new(),
        swift_language_mode: "5".into(),
        deployment_target: None,
        package_access: true,
        c_language_standard: None,
        cxx_language_standard: None,
        binary_xcframework_path: None,
        system_modulemap_path: None,
        plugin_usages: Vec::new(),
    };
    let spec_a = make_spm_spec(&wt_a, &swift_a);
    let spec_b = make_spm_spec(&wt_b, &swift_b);
    let tuning = SpmBuildTuning::from_build_settings(&BTreeMap::new(), true, "arm64");
    let make_dep = |hdr: &Path, mm: &Path| SpmInterfaceInfo {
        module_name: "CLib".into(),
        swiftmodule_dir: None,
        swiftmodule_digest: None,
        abi_pruned: false,
        recompiled_this_build: false,
        public_headers_dir: Some(hdr.to_path_buf()),
        modulemap_path: Some(mm.to_path_buf()),
        macro_plugins: Vec::new(),
        xcframeworks: Vec::new(),
        linker_frameworks: Vec::new(),
        linker_libraries: Vec::new(),
        has_cxx: false,
        compile_framework_dir: None,
    };
    let dep_a = vec![make_dep(&hdr_a, &mm_a)];
    let dep_b = vec![make_dep(&hdr_b, &mm_b)];
    let srcs_a = vec![("Sources/App/Main.swift".to_string(), &spec_a.sources[0])];
    let srcs_b = vec![("Sources/App/Main.swift".to_string(), &spec_b.sources[0])];
    let (spm_key_a, _) = compute_spm_target_cache_key(
        &SpmTargetKeyInputs {
            tc_domain: &tc_domain,
            xcode_product_build: "16F6",
            spec: &spec_a,
            repo_root: Some(&wt_a),
            package_c99: "Pkg",
            is_debug: true,
            enable_spm_testing: false,
            enable_spm_hot_ready: false,
            uses_testing_frameworks: false,
            use_single_fe_wmo: false,
            tuning: &tuning,
            swift_xcc_flags: &[],
            target_macros: &[],
            target_xcframeworks: &[],
            dep_arts: &dep_a,
            hdr_dirs: std::slice::from_ref(&hdr_a),
            sorted_sources: &srcs_a,
            plugin_generated_swift: &[],
            has_declared_resources: false,
        },
        None,
        &stat_cache,
        &hdr_dir_cache,
    )
    .unwrap();
    let (spm_key_b, _) = compute_spm_target_cache_key(
        &SpmTargetKeyInputs {
            tc_domain: &tc_domain,
            xcode_product_build: "16F6",
            spec: &spec_b,
            repo_root: Some(&wt_b),
            package_c99: "Pkg",
            is_debug: true,
            enable_spm_testing: false,
            enable_spm_hot_ready: false,
            uses_testing_frameworks: false,
            use_single_fe_wmo: false,
            tuning: &tuning,
            swift_xcc_flags: &[],
            target_macros: &[],
            target_xcframeworks: &[],
            dep_arts: &dep_b,
            hdr_dirs: std::slice::from_ref(&hdr_b),
            sorted_sources: &srcs_b,
            plugin_generated_swift: &[],
            has_declared_resources: false,
        },
        None,
        &stat_cache,
        &hdr_dir_cache,
    )
    .unwrap();
    assert_eq!(
        spm_key_a, spm_key_b,
        "downstream Swift SPM CAS key must match across worktrees despite different synthesized modulemap umbrella paths"
    );

    // 2. Downstream Swift Xcode target (`compute_swift_target_cache_key_fast`) matches across worktrees.
    let (sw_key_a, _) = compute_swift_target_cache_key_fast(
        &SwiftKeyInputs {
            tag: b"mm-norm\0",
            source_root: &wt_a,
            flags: &[],
            application_extension_api_only: false,
            objc_header_name: None,
            macro_digests: &[],
            bridging_header: None,
            dep_swiftmodules: &[],
            dep_modulemaps: std::slice::from_ref(&mm_a),
            header_dirs: std::slice::from_ref(&hdr_a),
            swift_files: std::slice::from_ref(&swift_a),
            underlying_module_digest: None,
            dep_frameworks_digest: None,
            xcframework_digests: &[],
            llvm_lto: LlvmLtoMode::Off,
        },
        None,
        &ctx,
    )
    .unwrap();
    let (sw_key_b, _) = compute_swift_target_cache_key_fast(
        &SwiftKeyInputs {
            tag: b"mm-norm\0",
            source_root: &wt_b,
            flags: &[],
            application_extension_api_only: false,
            objc_header_name: None,
            macro_digests: &[],
            bridging_header: None,
            dep_swiftmodules: &[],
            dep_modulemaps: std::slice::from_ref(&mm_b),
            header_dirs: std::slice::from_ref(&hdr_b),
            swift_files: std::slice::from_ref(&swift_b),
            underlying_module_digest: None,
            dep_frameworks_digest: None,
            xcframework_digests: &[],
            llvm_lto: LlvmLtoMode::Off,
        },
        None,
        &ctx,
    )
    .unwrap();
    assert_eq!(
        sw_key_a, sw_key_b,
        "downstream Swift Xcode CAS key must match across worktrees"
    );

    // 3. Downstream C/ObjC Xcode target (`compute_c_target_hdr_fingerprints`) matches across worktrees.
    let c_fp_a = compute_c_target_hdr_fingerprints(
        std::slice::from_ref(&hdr_a),
        None,
        &[],
        std::slice::from_ref(&mm_a),
        &[],
        None,
        &wt_a,
        &hdr_dir_cache,
        &stat_cache,
    )
    .unwrap();
    let c_fp_b = compute_c_target_hdr_fingerprints(
        std::slice::from_ref(&hdr_b),
        None,
        &[],
        std::slice::from_ref(&mm_b),
        &[],
        None,
        &wt_b,
        &hdr_dir_cache,
        &stat_cache,
    )
    .unwrap();
    assert_eq!(
        c_fp_a.without_pch, c_fp_b.without_pch,
        "downstream C/ObjC header fingerprint must match across worktrees"
    );

    // Mutating the underlying C header in worktree B MUST still invalidate all downstream keys!
    fs::write(hdr_b.join("clib.h"), b"int clib_v2_changed(void);\n").unwrap();
    let hdr_dir_cache_2 = std::sync::Mutex::new(BTreeMap::new());
    let c_fp_b2 = compute_c_target_hdr_fingerprints(
        std::slice::from_ref(&hdr_b),
        None,
        &[],
        std::slice::from_ref(&mm_b),
        &[],
        None,
        &wt_b,
        &hdr_dir_cache_2,
        &stat_cache,
    )
    .unwrap();
    assert_ne!(c_fp_a.without_pch, c_fp_b2.without_pch);
}

#[test]
fn c_objc_target_hdr_fingerprint_and_cache_key_invalidate_on_xcframework_mutation() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("App");
    let src_m = repo.join("View.m");
    let xcf_dir = repo.join("Vendor/Foo.xcframework");
    let slice_dir = xcf_dir.join("ios-arm64-simulator");
    let fw_dir = slice_dir.join("Foo.framework");
    fs::create_dir_all(fw_dir.join("Headers")).unwrap();
    fs::create_dir_all(fw_dir.join("Modules")).unwrap();
    fs::write(&src_m, b"@import Foo;\nint use_foo(void) { return 1; }\n").unwrap();
    fs::write(fw_dir.join("Foo"), b"\xCF\xFA\xED\xFEbinary-v1").unwrap();
    fs::write(fw_dir.join("Headers/Foo.h"), b"int foo_api(void);\n").unwrap();
    fs::write(
        fw_dir.join("Modules/module.modulemap"),
        b"framework module Foo { umbrella header \"Foo.h\" export * }\n",
    )
    .unwrap();

    let slice = crate::xcframework::ResolvedXcFrameworkSlice {
        xcframework_name: "Foo".into(),
        xcframework_dir: xcf_dir.clone(),
        info: crate::xcframework::XcFrameworkSliceInfo {
            library_identifier: "ios-arm64-simulator".into(),
            library_path: "Foo.framework".into(),
            binary_path: None,
            headers_path: Some("Foo.framework/Headers".into()),
            bitcode_symbol_maps_path: None,
            debug_symbols_path: None,
            supported_architectures: vec!["arm64".into()],
            supported_platform: "ios".into(),
            supported_platform_variant: Some("simulator".into()),
        },
        slice_dir,
        library_path: fw_dir.clone(),
        binary_path: fw_dir.join("Foo"),
        binary_rel_in_framework: Some(PathBuf::from("Foo")),
        framework_name: Some("Foo".into()),
        linkage: crate::xcframework::XcFrameworkLinkage::DynamicFramework,
        headers_dir: Some(fw_dir.join("Headers")),
        modulemap_path: Some(fw_dir.join("Modules/module.modulemap")),
        swiftmodule_search_dir: None,
        companion_bundles: Vec::new(),
    };

    let tc_domain = [0x77u8; 32];
    let stat_cache = crate::spm_graph::StatHashCache::load(td.path());
    let hdr_dir_cache = std::sync::Mutex::new(BTreeMap::new());
    let fp1 = compute_c_target_hdr_fingerprints(
        &[],
        None,
        &[],
        &[],
        std::slice::from_ref(&slice),
        None,
        &repo,
        &hdr_dir_cache,
        &stat_cache,
    )
    .unwrap();
    let key1 = compute_c_file_cache_key_with_pods(
        &src_m,
        &repo,
        &slice.compiler_flags_clang(),
        &tc_domain,
        &fp1.without_pch,
        Some(&stat_cache),
        None,
    )
    .unwrap();

    // Mutate header inside the `.xcframework` in place (same path, different content length/bytes).
    fs::write(
        fw_dir.join("Headers/Foo.h"),
        b"int foo_api(int extra_arg);\n",
    )
    .unwrap();
    let fp2 = compute_c_target_hdr_fingerprints(
        &[],
        None,
        &[],
        &[],
        std::slice::from_ref(&slice),
        None,
        &repo,
        &hdr_dir_cache,
        &stat_cache,
    )
    .unwrap();
    let key2 = compute_c_file_cache_key_with_pods(
        &src_m,
        &repo,
        &slice.compiler_flags_clang(),
        &tc_domain,
        &fp2.without_pch,
        Some(&stat_cache),
        None,
    )
    .unwrap();
    assert_ne!(
        fp1.without_pch, fp2.without_pch,
        "mutating .xcframework headers must invalidate compute_c_target_hdr_fingerprints"
    );
    assert_ne!(
        key1, key2,
        "mutating .xcframework headers must invalidate compute_c_file_cache_key_with_pods"
    );
}

#[test]
fn spm_objc_compile_args_and_cas_key_include_fmodule_name() {
    let td = tempfile::tempdir().unwrap();
    let pkg_root = td.path().join("ObjCPkg");
    let objc_m = pkg_root.join("Sources/MyObjCMod/Foo.m");
    let objcpp_mm = pkg_root.join("Sources/MyObjCMod/Bar.mm");
    let plain_c = pkg_root.join("Sources/MyObjCMod/Baz.c");
    fs::create_dir_all(objc_m.parent().unwrap()).unwrap();
    fs::write(&objc_m, b"#import <MyObjCMod/Foo.h>\n").unwrap();
    fs::write(&objcpp_mm, b"#import <MyObjCMod/Foo.h>\n").unwrap();
    fs::write(&plain_c, b"int baz(void) { return 0; }\n").unwrap();

    let make_spec = |mod_name: &str, c_flags: Vec<String>| crate::spm_graph::ResolvedSpmTarget {
        key: format!("pkg::{mod_name}"),
        package_name: "ObjCPkg".into(),
        package_identity: "objcpkg".into(),
        package_root: pkg_root.clone(),
        name: mod_name.into(),
        module_name: mod_name.into(),
        target_type: crate::spm_graph::SpmTargetType::Regular,
        target_dir: pkg_root.join("Sources/MyObjCMod"),
        sources: vec![crate::pbxproj_build::PbxSourceFile {
            path: objc_m.clone(),
            language: crate::pbxproj_build::SourceLanguage::ObjC,
            compiler_flags: Vec::new(),
        }],
        public_headers_dir: None,
        header_search_dirs: Vec::new(),
        resources: Vec::new(),
        copy_resources: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        dependency_keys: Vec::new(),
        has_unrepresented_host_deps: false,
        swift_flags: Vec::new(),
        c_flags,
        cxx_flags: Vec::new(),
        linker_frameworks: Vec::new(),
        linker_libraries: Vec::new(),
        swift_language_mode: "5".into(),
        deployment_target: None,
        package_access: true,
        c_language_standard: None,
        cxx_language_standard: None,
        binary_xcframework_path: None,
        system_modulemap_path: None,
        plugin_usages: Vec::new(),
    };

    let spec = make_spec("MyObjCMod", Vec::new());
    let src_m = crate::pbxproj_build::PbxSourceFile {
        path: objc_m.clone(),
        language: crate::pbxproj_build::SourceLanguage::ObjC,
        compiler_flags: Vec::new(),
    };
    let (m_flags, _) = build_spm_c_source_compile_args(
        &spec,
        &src_m,
        "arm64-apple-ios17.0-simulator",
        Path::new("/SDK"),
        "-O0",
        LlvmLtoMode::Off,
        &[],
        &[],
        &[],
        td.path(),
    );
    assert!(m_flags.contains(&"-fmodules".to_string()));
    assert!(
        m_flags.contains(&"-DSWIFT_PACKAGE=1".to_string()),
        "SPM C/ObjC targets must define SWIFT_PACKAGE=1: {m_flags:?}"
    );
    assert!(
        m_flags.contains(&"-DDEBUG=1".to_string()),
        "Debug SPM C/ObjC targets must define DEBUG=1: {m_flags:?}"
    );
    let (acc_h, acc_m) = spm_target::render_objc_spm_resource_bundle_accessor(
        "libPhoneNumber-iOS",
        "Pkg_Mod.bundle",
    );
    assert!(
        acc_h.contains("#define SWIFTPM_MODULE_BUNDLE libPhoneNumber_iOS_SWIFTPM_MODULE_BUNDLE()")
    );
    assert!(acc_m.contains("NSString *bundleName = @\"Pkg_Mod.bundle\";"));
    assert!(
        m_flags.contains(&"-fmodule-name=MyObjCMod".to_string()),
        "ObjC SPM target with -fmodules must pass -fmodule-name=<module_name>: {m_flags:?}"
    );

    let src_mm = crate::pbxproj_build::PbxSourceFile {
        path: objcpp_mm,
        language: crate::pbxproj_build::SourceLanguage::ObjCpp,
        compiler_flags: Vec::new(),
    };
    let (mm_flags, _) = build_spm_c_source_compile_args(
        &spec,
        &src_mm,
        "arm64-apple-ios17.0-simulator",
        Path::new("/SDK"),
        "-O0",
        LlvmLtoMode::Off,
        &[],
        &[],
        &[],
        td.path(),
    );
    assert!(mm_flags.contains(&"-fmodules".to_string()));
    assert!(mm_flags.contains(&"-fmodule-name=MyObjCMod".to_string()));

    // Plain C omits both `-fmodules` and `-fmodule-name=`.
    let src_c = crate::pbxproj_build::PbxSourceFile {
        path: plain_c,
        language: crate::pbxproj_build::SourceLanguage::C,
        compiler_flags: Vec::new(),
    };
    let (c_flags, _) = build_spm_c_source_compile_args(
        &spec,
        &src_c,
        "arm64-apple-ios17.0-simulator",
        Path::new("/SDK"),
        "-O0",
        LlvmLtoMode::Off,
        &[],
        &[],
        &[],
        td.path(),
    );
    assert!(!c_flags.contains(&"-fmodules".to_string()));
    assert!(!c_flags.iter().any(|f| f.starts_with("-fmodule-name=")));

    // `-fno-modules` suppresses both `-fmodules` and `-fmodule-name=`.
    let spec_nomod = make_spec("MyObjCMod", vec!["-fno-modules".into()]);
    let (nomod_flags, _) = build_spm_c_source_compile_args(
        &spec_nomod,
        &src_m,
        "arm64-apple-ios17.0-simulator",
        Path::new("/SDK"),
        "-O0",
        LlvmLtoMode::Off,
        &[],
        &[],
        &[],
        td.path(),
    );
    assert!(!nomod_flags.contains(&"-fmodules".to_string()));
    assert!(!nomod_flags.iter().any(|f| f.starts_with("-fmodule-name=")));

    // Different module name changes both per-file `.o` CAS key and SPM target CAS key.
    let spec_alt = make_spec("OtherObjCMod", Vec::new());
    let (alt_flags, _) = build_spm_c_source_compile_args(
        &spec_alt,
        &src_m,
        "arm64-apple-ios17.0-simulator",
        Path::new("/SDK"),
        "-O0",
        LlvmLtoMode::Off,
        &[],
        &[],
        &[],
        td.path(),
    );
    assert!(alt_flags.contains(&"-fmodule-name=OtherObjCMod".to_string()));

    let tc_domain = [0x11u8; 32];
    let stat_cache = crate::spm_graph::StatHashCache::load(td.path());
    let hdr_dir_cache = std::sync::Mutex::new(BTreeMap::new());
    let o_key_1 = compute_c_file_cache_key_with_pods(
        &objc_m,
        &pkg_root,
        &m_flags,
        &tc_domain,
        &[0u8; 32],
        Some(&stat_cache),
        None,
    )
    .unwrap();
    let o_key_2 = compute_c_file_cache_key_with_pods(
        &objc_m,
        &pkg_root,
        &alt_flags,
        &tc_domain,
        &[0u8; 32],
        Some(&stat_cache),
        None,
    )
    .unwrap();
    assert_ne!(o_key_1, o_key_2);

    let tuning = SpmBuildTuning::from_build_settings(&BTreeMap::new(), true, "arm64");
    let srcs1 = vec![("Sources/MyObjCMod/Foo.m".to_string(), &spec.sources[0])];
    let srcs2 = vec![("Sources/MyObjCMod/Foo.m".to_string(), &spec_alt.sources[0])];
    let (t_key_1, _) = compute_spm_target_cache_key(
        &SpmTargetKeyInputs {
            tc_domain: &tc_domain,
            xcode_product_build: "16F6",
            spec: &spec,
            repo_root: None,
            package_c99: "ObjCPkg",
            is_debug: true,
            enable_spm_testing: false,
            enable_spm_hot_ready: false,
            uses_testing_frameworks: false,
            use_single_fe_wmo: false,
            tuning: &tuning,
            swift_xcc_flags: &[],
            target_macros: &[],
            target_xcframeworks: &[],
            dep_arts: &[],
            hdr_dirs: &[],
            sorted_sources: &srcs1,
            plugin_generated_swift: &[],
            has_declared_resources: false,
        },
        None,
        &stat_cache,
        &hdr_dir_cache,
    )
    .unwrap();
    let (t_key_2, _) = compute_spm_target_cache_key(
        &SpmTargetKeyInputs {
            tc_domain: &tc_domain,
            xcode_product_build: "16F6",
            spec: &spec_alt,
            repo_root: None,
            package_c99: "ObjCPkg",
            is_debug: true,
            enable_spm_testing: false,
            enable_spm_hot_ready: false,
            uses_testing_frameworks: false,
            use_single_fe_wmo: false,
            tuning: &tuning,
            swift_xcc_flags: &[],
            target_macros: &[],
            target_xcframeworks: &[],
            dep_arts: &[],
            hdr_dirs: &[],
            sorted_sources: &srcs2,
            plugin_generated_swift: &[],
            has_declared_resources: false,
        },
        None,
        &stat_cache,
        &hdr_dir_cache,
    )
    .unwrap();
    assert_ne!(t_key_1, t_key_2);
}

#[test]
fn pbx_plan_v5_cache_invalidates_when_file_added_to_xcode16_synchronized_folder() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("SyncAppRepo");
    let app_dir = repo.join("App");
    let proj_dir = repo.join("SyncApp.xcodeproj");
    fs::create_dir_all(&app_dir).unwrap();
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(app_dir.join("One.swift"), "struct One {}\n").unwrap();
    let pbx = r#"// !$*UTF8*$!
{
    archiveVersion = 1;
    classes = {};
    objectVersion = 77;
    objects = {
        SYNC_APP = {
            isa = PBXFileSystemSynchronizedRootGroup;
            path = App;
            sourceTree = "<group>";
        };
        MAIN = {
            isa = PBXGroup;
            children = (SYNC_APP);
            sourceTree = "<group>";
        };
        CFG = {
            isa = XCBuildConfiguration;
            name = Debug;
            buildSettings = {
                PRODUCT_NAME = SyncApp;
                PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.syncapp;
            };
        };
        CL = { isa = XCConfigurationList; buildConfigurations = (CFG); defaultConfigurationName = Debug; };
        TGT = {
            isa = PBXNativeTarget;
            name = SyncApp;
            productName = SyncApp;
            productType = "com.apple.product-type.application";
            buildConfigurationList = CL;
            buildPhases = ();
            fileSystemSynchronizedGroups = (SYNC_APP);
        };
        PROJ = { isa = PBXProject; mainGroup = MAIN; buildConfigurationList = CL; targets = (TGT); };
    };
    rootObject = PROJ;
}
"#;
    fs::write(proj_dir.join("project.pbxproj"), pbx).unwrap();

    let cache_dir = td.path().join("cas");
    let stat_cache = StatHashCache::load(&cache_dir);
    let extra = BTreeMap::new();

    let plan1 = load_or_parse_xcodeproj_cached(
        &proj_dir,
        "Debug",
        ApplePlatform::IosSimulator,
        "18.0",
        &extra,
        &cache_dir,
        &stat_cache,
    )
    .unwrap();
    assert_eq!(plan1.targets[0].sources.len(), 1);

    // Add a new `.swift` file into the synchronized folder WITHOUT touching `project.pbxproj`!
    fs::write(app_dir.join("Two.swift"), "struct Two {}\n").unwrap();

    let plan2 = load_or_parse_xcodeproj_cached(
        &proj_dir,
        "Debug",
        ApplePlatform::IosSimulator,
        "18.0",
        &extra,
        &cache_dir,
        &stat_cache,
    )
    .unwrap();
    let names: Vec<String> = plan2.targets[0]
        .sources
        .iter()
        .filter_map(|s| {
            s.path
                .file_name()
                .and_then(|n| n.to_str())
                .map(String::from)
        })
        .collect();
    assert_eq!(
        names.len(),
        2,
        "pbx-plan-v5 must invalidate on synchronized folder additions, got {names:?}"
    );
    assert!(names.contains(&"Two.swift".to_string()));
}

#[test]
fn xcframework_inplace_mutation_invalidates_swift_spm_and_link_keys_and_link_preserves_order() {
    let td = tempfile::tempdir().unwrap();
    let xcf_dir = td.path().join("Sample.xcframework");
    let slice_dir = xcf_dir.join("ios-arm64-simulator");
    let fw_dir = slice_dir.join("Sample.framework");
    let hdr_dir = fw_dir.join("Headers");
    let mod_dir = fw_dir.join("Modules");
    let smod_dir = mod_dir.join("Sample.swiftmodule");
    fs::create_dir_all(&hdr_dir).unwrap();
    fs::create_dir_all(&smod_dir).unwrap();
    fs::write(
        xcf_dir.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundlePackageType</key><string>XFWK</string>
  <key>XCFrameworkFormatVersion</key><string>1.0</string>
  <key>AvailableLibraries</key><array><dict>
    <key>LibraryIdentifier</key><string>ios-arm64-simulator</string>
    <key>LibraryPath</key><string>Sample.framework</string>
    <key>SupportedArchitectures</key><array><string>arm64</string></array>
    <key>SupportedPlatform</key><string>ios</string>
    <key>SupportedPlatformVariant</key><string>simulator</string>
  </dict></array>
</dict></plist>"#,
    )
    .unwrap();
    // Static archive magic (`!<arch>\n`) so linkage resolves cleanly as StaticFramework.
    let bin_path = fw_dir.join("Sample");
    fs::write(&bin_path, b"!<arch>\nv1-binary-payload").unwrap();
    fs::write(hdr_dir.join("Sample.h"), b"int sample_v1(void);\n").unwrap();
    fs::write(
        mod_dir.join("module.modulemap"),
        b"framework module Sample { umbrella header \"Sample.h\" export * }\n",
    )
    .unwrap();
    fs::write(
        smod_dir.join("arm64-apple-ios-simulator.swiftinterface"),
        b"// v1\n",
    )
    .unwrap();

    let xcf = crate::xcframework::resolve_xcframework_slice(
        &xcf_dir,
        ApplePlatform::IosSimulator,
        "arm64",
    )
    .unwrap();

    let cache_dir = td.path().join("cas");
    let stat_cache = StatHashCache::load(&cache_dir);
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let tc = synthetic_test_toolchain(td.path(), None);
    let tc_domain = [0x11u8; 32];
    let shared_mc = td.path().join("mc");
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: Some(&tc_domain),
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &shared_mc,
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
    let swift_src = td.path().join("App.swift");
    fs::write(&swift_src, "import Sample\n").unwrap();

    let d1 = fingerprint_xcframework_slice(&xcf, &stat_cache).unwrap();
    let (sw1, _) = compute_swift_target_cache_key_fast(
        &SwiftKeyInputs {
            tag: b"t\0",
            source_root: td.path(),
            flags: &[],
            application_extension_api_only: false,
            objc_header_name: None,
            macro_digests: &[],
            bridging_header: None,
            dep_swiftmodules: &[],
            dep_modulemaps: &[],
            header_dirs: &[],
            swift_files: std::slice::from_ref(&swift_src),
            underlying_module_digest: None,
            dep_frameworks_digest: None,
            xcframework_digests: &[d1],
            llvm_lto: LlvmLtoMode::Off,
        },
        None,
        &ctx,
    )
    .unwrap();
    let lk1 = compute_link_cache_key_with_precomputed(&LinkKeyInputs {
        tc_domain: &tc_domain,
        triple: "arm64-apple-ios17.0-simulator",
        is_dylib: false,
        is_appex: false,
        is_debug: true,
        install_name: None,
        source_root: td.path(),
        normalized_link_flags: &[],
        ordered_inputs: &[LinkKeyInput::Precomputed(d1)],
        cocoapods_state_digest: None,
    })
    .unwrap();
    let spm_spec = crate::spm_graph::ResolvedSpmTarget {
        key: "pkg::Consumer".into(),
        package_name: "Pkg".into(),
        package_identity: "pkg".into(),
        package_root: td.path().to_path_buf(),
        name: "Consumer".into(),
        module_name: "Consumer".into(),
        target_type: crate::spm_graph::SpmTargetType::Regular,
        target_dir: td.path().to_path_buf(),
        sources: Vec::new(),
        public_headers_dir: None,
        header_search_dirs: Vec::new(),
        resources: Vec::new(),
        copy_resources: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        dependency_keys: Vec::new(),
        has_unrepresented_host_deps: false,
        swift_flags: Vec::new(),
        c_flags: Vec::new(),
        cxx_flags: Vec::new(),
        linker_frameworks: Vec::new(),
        linker_libraries: Vec::new(),
        swift_language_mode: "5".into(),
        deployment_target: None,
        package_access: true,
        c_language_standard: None,
        cxx_language_standard: None,
        binary_xcframework_path: None,
        system_modulemap_path: None,
        plugin_usages: Vec::new(),
    };
    let tuning = SpmBuildTuning::from_build_settings(&BTreeMap::new(), true, "arm64");
    let xcf_slice = std::slice::from_ref(&xcf);
    let (spm1, _) = spm_target::compute_spm_target_cache_key(
        &spm_target::SpmTargetKeyInputs {
            tc_domain: &tc_domain,
            xcode_product_build: "16A242d",
            spec: &spm_spec,
            repo_root: None,
            package_c99: "pkg",
            is_debug: true,
            enable_spm_testing: false,
            enable_spm_hot_ready: false,
            uses_testing_frameworks: false,
            use_single_fe_wmo: false,
            tuning: &tuning,
            swift_xcc_flags: &[],
            target_macros: &[],
            target_xcframeworks: xcf_slice,
            dep_arts: &[],
            hdr_dirs: &[],
            sorted_sources: &[],
            plugin_generated_swift: &[],
            has_declared_resources: false,
        },
        None,
        &stat_cache,
        &hdr_cache,
    )
    .unwrap();

    // Mutate binary in place -> digest, Swift key, SPM key, and Link key MUST all change!
    fs::write(&bin_path, b"!<arch>\nv2-binary-payload-mutated").unwrap();
    let d2 = fingerprint_xcframework_slice(&xcf, &stat_cache).unwrap();
    assert_ne!(d1, d2);
    let (sw2, _) = compute_swift_target_cache_key_fast(
        &SwiftKeyInputs {
            tag: b"t\0",
            source_root: td.path(),
            flags: &[],
            application_extension_api_only: false,
            objc_header_name: None,
            macro_digests: &[],
            bridging_header: None,
            dep_swiftmodules: &[],
            dep_modulemaps: &[],
            header_dirs: &[],
            swift_files: std::slice::from_ref(&swift_src),
            underlying_module_digest: None,
            dep_frameworks_digest: None,
            xcframework_digests: &[d2],
            llvm_lto: LlvmLtoMode::Off,
        },
        None,
        &ctx,
    )
    .unwrap();
    let lk2 = compute_link_cache_key_with_precomputed(&LinkKeyInputs {
        tc_domain: &tc_domain,
        triple: "arm64-apple-ios17.0-simulator",
        is_dylib: false,
        is_appex: false,
        is_debug: true,
        install_name: None,
        source_root: td.path(),
        normalized_link_flags: &[],
        ordered_inputs: &[LinkKeyInput::Precomputed(d2)],
        cocoapods_state_digest: None,
    })
    .unwrap();
    let (spm2, _) = spm_target::compute_spm_target_cache_key(
        &spm_target::SpmTargetKeyInputs {
            tc_domain: &tc_domain,
            xcode_product_build: "16A242d",
            spec: &spm_spec,
            repo_root: None,
            package_c99: "pkg",
            is_debug: true,
            enable_spm_testing: false,
            enable_spm_hot_ready: false,
            uses_testing_frameworks: false,
            use_single_fe_wmo: false,
            tuning: &tuning,
            swift_xcc_flags: &[],
            target_macros: &[],
            target_xcframeworks: xcf_slice,
            dep_arts: &[],
            hdr_dirs: &[],
            sorted_sources: &[],
            plugin_generated_swift: &[],
            has_declared_resources: false,
        },
        None,
        &stat_cache,
        &hdr_cache,
    )
    .unwrap();
    assert_ne!(sw1, sw2);
    assert_ne!(spm1, spm2);
    assert_ne!(lk1, lk2);

    // Mutate swiftinterface in place -> digest and SPM key change again!
    fs::write(
        smod_dir.join("arm64-apple-ios-simulator.swiftinterface"),
        b"// v2 interface\n",
    )
    .unwrap();
    let d3 = fingerprint_xcframework_slice(&xcf, &stat_cache).unwrap();
    assert_ne!(d2, d3);
    let (spm3, _) = spm_target::compute_spm_target_cache_key(
        &spm_target::SpmTargetKeyInputs {
            tc_domain: &tc_domain,
            xcode_product_build: "16A242d",
            spec: &spm_spec,
            repo_root: None,
            package_c99: "pkg",
            is_debug: true,
            enable_spm_testing: false,
            enable_spm_hot_ready: false,
            uses_testing_frameworks: false,
            use_single_fe_wmo: false,
            tuning: &tuning,
            swift_xcc_flags: &[],
            target_macros: &[],
            target_xcframeworks: xcf_slice,
            dep_arts: &[],
            hdr_dirs: &[],
            sorted_sources: &[],
            plugin_generated_swift: &[],
            has_declared_resources: false,
        },
        None,
        &stat_cache,
        &hdr_cache,
    )
    .unwrap();
    assert_ne!(spm2, spm3);

    // Link key preserves exact interleaved order of File and Precomputed inputs.
    let obj_a = td.path().join("a.o");
    fs::write(&obj_a, b"OBJ_A").unwrap();
    let k_ab = compute_link_cache_key_with_precomputed(&LinkKeyInputs {
        tc_domain: &tc_domain,
        triple: "arm64-apple-ios17.0-simulator",
        is_dylib: false,
        is_appex: false,
        is_debug: true,
        install_name: None,
        source_root: td.path(),
        normalized_link_flags: &[],
        ordered_inputs: &[
            LinkKeyInput::File(obj_a.clone()),
            LinkKeyInput::Precomputed(d2),
        ],
        cocoapods_state_digest: None,
    })
    .unwrap();
    let k_ba = compute_link_cache_key_with_precomputed(&LinkKeyInputs {
        tc_domain: &tc_domain,
        triple: "arm64-apple-ios17.0-simulator",
        is_dylib: false,
        is_appex: false,
        is_debug: true,
        install_name: None,
        source_root: td.path(),
        normalized_link_flags: &[],
        ordered_inputs: &[LinkKeyInput::Precomputed(d2), LinkKeyInput::File(obj_a)],
        cocoapods_state_digest: None,
    })
    .unwrap();
    assert_ne!(k_ab, k_ba, "link cache key must preserve exact input order");
}

#[test]
fn application_extension_api_only_sets_flags_and_separates_swift_and_c_cas_keys() {
    let td = tempfile::tempdir().unwrap();
    let c_src = td.path().join("Util.m");
    let sw_src = td.path().join("Util.swift");
    fs::write(&c_src, "int util(void) { return 1; }\n").unwrap();
    fs::write(&sw_src, "public func util() -> Int { 1 }\n").unwrap();

    let mut fw_no = ResolvedPbxTarget {
        id: "FW1".into(),
        name: "SharedKit".into(),
        product_name: "SharedKit".into(),
        module_name: "SharedKit".into(),
        product_type: "com.apple.product-type.framework".into(),
        bundle_id: "io.xcloom.sharedkit".into(),
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        deployment_target: "17.0".into(),
        explicit_deployment_target: None,
        infoplist_file: None,
        info_plist_properties: Default::default(),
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
        build_settings: BTreeMap::new(),
        settings_diagnostics: Vec::new(),
    };
    let mut fw_yes = fw_no.clone();
    fw_yes
        .build_settings
        .insert("APPLICATION_EXTENSION_API_ONLY".into(), "yes".into());
    fw_no
        .build_settings
        .insert("APPLICATION_EXTENSION_API_ONLY".into(), "NO".into());

    assert!(!target_application_extension_api_only(&fw_no, false));
    assert!(target_application_extension_api_only(&fw_yes, false));
    assert!(target_application_extension_api_only(&fw_no, true));

    let pbx_c = crate::PbxSourceFile {
        path: c_src.clone(),
        language: crate::SourceLanguage::ObjC,
        compiler_flags: Vec::new(),
    };
    let hdr_fps = CTargetHeaderFingerprints {
        with_pch: [0u8; 32],
        without_pch: [0u8; 32],
    };
    let (flags_no, _, fp_no) = build_c_source_compile_args(&CSourceCompileArgsSpec {
        target: &fw_no,
        src: &pbx_c,
        triple: "arm64-apple-ios17.0-simulator",
        sdk_path: td.path(),
        developer_dir: None,
        is_debug: true,
        is_appex: false,
        emit_debug_info: true,
        source_root: td.path(),
        shared_module_cache: td.path(),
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
    let (flags_yes, _, fp_yes) = build_c_source_compile_args(&CSourceCompileArgsSpec {
        target: &fw_yes,
        src: &pbx_c,
        triple: "arm64-apple-ios17.0-simulator",
        sdk_path: td.path(),
        developer_dir: None,
        is_debug: true,
        is_appex: false,
        emit_debug_info: true,
        source_root: td.path(),
        shared_module_cache: td.path(),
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
    assert!(!flags_no.iter().any(|f| f == "-fapplication-extension"));
    assert!(flags_yes.iter().any(|f| f == "-fapplication-extension"));

    let tc_domain = [0x22u8; 32];
    let c_key_no =
        compute_c_file_cache_key(&c_src, td.path(), &flags_no, &tc_domain, &fp_no, None).unwrap();
    let c_key_yes =
        compute_c_file_cache_key(&c_src, td.path(), &flags_yes, &tc_domain, &fp_yes, None).unwrap();
    assert_ne!(c_key_no, c_key_yes);

    let cache_dir = td.path().join("cas");
    let stat_cache = StatHashCache::load(&cache_dir);
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let tc = synthetic_test_toolchain(td.path(), None);
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: Some(&tc_domain),
        cache_dir: &cache_dir,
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
    let (sw_key_no, _) = compute_swift_target_cache_key_fast(
        &SwiftKeyInputs {
            tag: b"t\0",
            source_root: td.path(),
            flags: &[],
            application_extension_api_only: false,
            objc_header_name: None,
            macro_digests: &[],
            bridging_header: None,
            dep_swiftmodules: &[],
            dep_modulemaps: &[],
            header_dirs: &[],
            swift_files: std::slice::from_ref(&sw_src),
            underlying_module_digest: None,
            dep_frameworks_digest: None,
            xcframework_digests: &[],
            llvm_lto: LlvmLtoMode::Off,
        },
        None,
        &ctx,
    )
    .unwrap();
    let (sw_key_yes, _) = compute_swift_target_cache_key_fast(
        &SwiftKeyInputs {
            tag: b"t\0",
            source_root: td.path(),
            flags: &[],
            application_extension_api_only: true,
            objc_header_name: None,
            macro_digests: &[],
            bridging_header: None,
            dep_swiftmodules: &[],
            dep_modulemaps: &[],
            header_dirs: &[],
            swift_files: std::slice::from_ref(&sw_src),
            underlying_module_digest: None,
            dep_frameworks_digest: None,
            xcframework_digests: &[],
            llvm_lto: LlvmLtoMode::Off,
        },
        None,
        &ctx,
    )
    .unwrap();
    assert_ne!(sw_key_no, sw_key_yes);
}

#[test]
fn spm_objc_compile_args_enable_fmodules_and_arc_and_reflect_in_cas_key() {
    use crate::pbxproj_build::{PbxSourceFile, SourceLanguage};
    use crate::spm_graph::{ResolvedSpmTarget, SpmTargetType};

    let td = tempfile::tempdir().unwrap();
    let pkg_root = td.path().join("RSDatabase");
    let src_dir = pkg_root.join("Sources/RSDatabaseObjC");
    let inc_dir = src_dir.join("include");
    let mc_dir = td.path().join("module-cache");
    fs::create_dir_all(&inc_dir).unwrap();
    fs::create_dir_all(&mc_dir).unwrap();

    let m_file = src_dir.join("FMDatabase.m");
    let mm_file = src_dir.join("Bridge.mm");
    let c_file = src_dir.join("sqlite_helper.c");
    fs::write(
        &m_file,
        "@import Foundation;\nint db_open(void) { return 1; }\n",
    )
    .unwrap();
    fs::write(
        &mm_file,
        "@import Foundation;\nextern \"C\" int db_cpp(void) { return 2; }\n",
    )
    .unwrap();
    fs::write(&c_file, "int db_c(void) { return 3; }\n").unwrap();

    let m_src = PbxSourceFile {
        path: m_file.clone(),
        language: SourceLanguage::ObjC,
        compiler_flags: Vec::new(),
    };
    let mm_src = PbxSourceFile {
        path: mm_file.clone(),
        language: SourceLanguage::ObjCpp,
        compiler_flags: Vec::new(),
    };
    let c_src = PbxSourceFile {
        path: c_file.clone(),
        language: SourceLanguage::C,
        compiler_flags: Vec::new(),
    };

    let make_spec = |c_flags: Vec<String>| ResolvedSpmTarget {
        key: "rsdatabase::RSDatabaseObjC".into(),
        package_name: "RSDatabase".into(),
        package_identity: "rsdatabase".into(),
        package_root: pkg_root.clone(),
        name: "RSDatabaseObjC".into(),
        module_name: "RSDatabaseObjC".into(),
        target_type: SpmTargetType::Regular,
        target_dir: src_dir.clone(),
        sources: vec![m_src.clone(), mm_src.clone(), c_src.clone()],
        public_headers_dir: Some(inc_dir.clone()),
        header_search_dirs: vec![inc_dir.clone()],
        resources: Vec::new(),
        copy_resources: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        dependency_keys: Vec::new(),
        has_unrepresented_host_deps: false,
        swift_flags: Vec::new(),
        c_flags,
        cxx_flags: Vec::new(),
        linker_frameworks: Vec::new(),
        linker_libraries: Vec::new(),
        swift_language_mode: "5".into(),
        deployment_target: None,
        package_access: true,
        c_language_standard: Some("gnu11".into()),
        cxx_language_standard: Some("c++17".into()),
        binary_xcframework_path: None,
        system_modulemap_path: None,
        plugin_usages: Vec::new(),
    };

    let spec_default = make_spec(Vec::new());
    let sdk = Path::new("/SDK");
    let hdr_dirs = vec![inc_dir.clone()];

    let dep_mm = td.path().join("dep-mod/module.modulemap");
    fs::create_dir_all(dep_mm.parent().unwrap()).unwrap();
    fs::write(&dep_mm, "module CocoaLumberjack { umbrella \".\" }\n").unwrap();
    let dep_mms = vec![dep_mm.clone()];

    // Default ObjC `.m` gets `-fmodules`, `-fobjc-arc`, unhashed `-fmodules-cache-path=...`,
    // and upstream SPM dependency `-fmodule-map-file=...` so `@import CocoaLumberjack;` resolves.
    let (m_hashed, m_unhashed) = spm_target::build_spm_c_source_compile_args(
        &spec_default,
        &m_src,
        "arm64-apple-ios17.0-simulator",
        sdk,
        "-O0",
        LlvmLtoMode::Off,
        &hdr_dirs,
        &dep_mms,
        &[],
        &mc_dir,
    );
    assert!(m_hashed.contains(&"-fmodules".to_string()));
    assert!(m_hashed.contains(&"-fobjc-arc".to_string()));
    assert!(m_unhashed
        .iter()
        .any(|a| a == &format!("-fmodules-cache-path={}", mc_dir.display())));
    assert!(m_unhashed
        .iter()
        .any(|a| a == &format!("-fmodule-map-file={}", dep_mm.display())));

    // Default ObjC++ `.mm` gets `-fmodules`, `-fobjc-arc`, `-std=c++17`, module cache path,
    // and upstream SPM dependency `-fmodule-map-file=...`.
    let (mm_hashed, mm_unhashed) = spm_target::build_spm_c_source_compile_args(
        &spec_default,
        &mm_src,
        "arm64-apple-ios17.0-simulator",
        sdk,
        "-O0",
        LlvmLtoMode::Off,
        &hdr_dirs,
        &dep_mms,
        &[],
        &mc_dir,
    );
    assert!(mm_hashed.contains(&"-fmodules".to_string()));
    assert!(mm_hashed.contains(&"-fobjc-arc".to_string()));
    assert!(mm_hashed.contains(&"-std=c++17".to_string()));
    assert!(mm_unhashed
        .iter()
        .any(|a| a == &format!("-fmodules-cache-path={}", mc_dir.display())));
    assert!(mm_unhashed
        .iter()
        .any(|a| a == &format!("-fmodule-map-file={}", dep_mm.display())));

    // Plain C `.c` does NOT receive `-fmodules`, `-fobjc-arc`, `-fmodules-cache-path=`,
    // or `-fmodule-map-file=`.
    let (c_hashed, c_unhashed) = spm_target::build_spm_c_source_compile_args(
        &spec_default,
        &c_src,
        "arm64-apple-ios17.0-simulator",
        sdk,
        "-O0",
        LlvmLtoMode::Off,
        &hdr_dirs,
        &dep_mms,
        &[],
        &mc_dir,
    );
    assert!(!c_hashed.contains(&"-fmodules".to_string()));
    assert!(!c_hashed.contains(&"-fobjc-arc".to_string()));
    assert!(!c_unhashed
        .iter()
        .any(|a| a.starts_with("-fmodules-cache-path=") || a.starts_with("-fmodule-map-file=")));

    // Explicit `-fno-objc-arc` suppresses `-fobjc-arc` while keeping `-fmodules`.
    let spec_no_arc = make_spec(vec!["-fno-objc-arc".into()]);
    let (no_arc_hashed, no_arc_unhashed) = spm_target::build_spm_c_source_compile_args(
        &spec_no_arc,
        &m_src,
        "arm64-apple-ios17.0-simulator",
        sdk,
        "-O0",
        LlvmLtoMode::Off,
        &hdr_dirs,
        &dep_mms,
        &[],
        &mc_dir,
    );
    assert!(no_arc_hashed.contains(&"-fmodules".to_string()));
    assert!(no_arc_hashed.contains(&"-fno-objc-arc".to_string()));
    assert!(!no_arc_hashed.contains(&"-fobjc-arc".to_string()));
    assert!(no_arc_unhashed
        .iter()
        .any(|a| a.starts_with("-fmodules-cache-path=")));

    // Explicit `-fno-modules` disables `-fmodules` and omits `-fmodules-cache-path=` & `-fmodule-map-file=`.
    let spec_no_mods = make_spec(vec!["-fno-modules".into()]);
    let (no_mod_hashed, no_mod_unhashed) = spm_target::build_spm_c_source_compile_args(
        &spec_no_mods,
        &m_src,
        "arm64-apple-ios17.0-simulator",
        sdk,
        "-O0",
        LlvmLtoMode::Off,
        &hdr_dirs,
        &dep_mms,
        &[],
        &mc_dir,
    );
    assert!(!no_mod_hashed.contains(&"-fmodules".to_string()));
    assert!(no_mod_hashed.contains(&"-fobjc-arc".to_string()));
    assert!(!no_mod_unhashed
        .iter()
        .any(|a| a.starts_with("-fmodules-cache-path=") || a.starts_with("-fmodule-map-file=")));

    // SPM target CAS key cleanly distinguishes default vs `-fno-objc-arc` vs `-fno-modules`.
    let cache_dir = td.path().join("cas");
    let stat_cache = StatHashCache::load(&cache_dir);
    let hdr_cache = Mutex::new(BTreeMap::new());
    let tc_domain = [0x5Au8; 32];
    let tuning = SpmBuildTuning::from_build_settings(&BTreeMap::new(), true, "arm64");
    let key_for = |spec: &ResolvedSpmTarget| -> String {
        let sorted_srcs: Vec<(String, &PbxSourceFile)> = spec
            .sources
            .iter()
            .map(|s| (crate::pbxproj_build::display_rel(&s.path, &pkg_root), s))
            .collect();
        spm_target::compute_spm_target_cache_key(
            &spm_target::SpmTargetKeyInputs {
                tc_domain: &tc_domain,
                xcode_product_build: "16A242d",
                spec,
                repo_root: None,
                package_c99: "rsdatabase",
                is_debug: true,
                enable_spm_testing: false,
                enable_spm_hot_ready: false,
                uses_testing_frameworks: false,
                use_single_fe_wmo: false,
                tuning: &tuning,
                swift_xcc_flags: &[],
                target_macros: &[],
                target_xcframeworks: &[],
                dep_arts: &[],
                hdr_dirs: &hdr_dirs,
                sorted_sources: &sorted_srcs,
                plugin_generated_swift: &[],
                has_declared_resources: false,
            },
            None,
            &stat_cache,
            &hdr_cache,
        )
        .unwrap()
        .0
    };
    let k_default = key_for(&spec_default);
    let k_no_arc = key_for(&spec_no_arc);
    let k_no_mods = key_for(&spec_no_mods);
    assert_ne!(k_default, k_no_arc);
    assert_ne!(k_default, k_no_mods);
    assert_ne!(k_no_arc, k_no_mods);
    let shared = make_spec(vec!["-DSHARED".into(), "-DSECOND".into()]);
    let mut split = make_spec(vec!["-DSHARED".into()]);
    split.cxx_flags.push("-DSECOND".into());
    assert_ne!(key_for(&shared), key_for(&split));
    for (src, cxx) in [(&m_src, false), (&mm_src, true), (&c_src, false)] {
        let (flags, _) = build_spm_c_source_compile_args(
            &split,
            src,
            "arm64-apple-ios17.0-simulator",
            sdk,
            "-O0",
            LlvmLtoMode::Off,
            &hdr_dirs,
            &dep_mms,
            &[],
            &mc_dir,
        );
        assert!(flags.iter().any(|f| f == "-DSHARED"));
        assert_eq!(flags.iter().any(|f| f == "-DSECOND"), cxx);
    }
}

#[test]
fn preflight_allows_unreferenced_spm_plugins_and_auto_resolves_local_remote_binary_target() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("AppRepo");
    let xp = repo.join("Demo.xcodeproj");
    let pkg_sdk = repo.join("Packages/JellyfinSDK");
    let pkg_bin = repo.join("Packages/BinaryDependencies");
    fs::create_dir_all(&xp).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(pkg_sdk.join("Sources/JellyfinAPI")).unwrap();
    fs::create_dir_all(pkg_bin.join("Sources/SignalFFIWrapper")).unwrap();

    fs::write(repo.join("Sources/App.swift"), "import Foundation\n").unwrap();
    fs::write(
        pkg_sdk.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "JellyfinSDK",
    products: [.library(name: "JellyfinAPI", targets: ["JellyfinAPI"])],
    dependencies: [
        .package(url: "https://github.com/apple/swift-docc-plugin.git", from: "1.3.0"),
    ],
    targets: [
        .target(name: "JellyfinAPI"),
        .binaryTarget(
            name: "openapi-generator",
            url: "https://example.com/openapi-generator.artifactbundle.zip",
            checksum: "aaaa"
        ),
        .plugin(
            name: "GenerateAPI",
            capability: .command(intent: .custom(verb: "gen", description: "gen")),
            dependencies: ["openapi-generator"]
        ),
    ]
)
"#,
    )
    .unwrap();
    fs::write(
        pkg_bin.join("Package.swift"),
        r#"// swift-tools-version: 6.0
import PackageDescription
let package = Package(
    name: "BinaryDependencies",
    products: [.library(name: "SignalFFI", targets: ["SignalFFIWrapper"])],
    targets: [
        .target(name: "SignalFFIWrapper", dependencies: ["LibSignalFFI"]),
        .binaryTarget(
            name: "LibSignalFFI",
            url: "https://example.com/LibSignalFFI.xcframework.zip",
            checksum: "bbbb"
        ),
    ]
)
"#,
    )
    .unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F_SW = {isa = PBXFileReference; path = Sources/App.swift; sourceTree = "<group>"; };
		F_APP = {isa = PBXFileReference; explicitFileType = wrapper.application; path = Demo.app; sourceTree = BUILT_PRODUCTS_DIR; };
		BF_SW = {isa = PBXBuildFile; fileRef = F_SW; };
		GRP = {isa = PBXGroup; children = (F_SW); sourceTree = "<group>"; };
		SRCS = {isa = PBXSourcesBuildPhase; files = (BF_SW); };
		PKG_SDK = {isa = XCLocalSwiftPackageReference; relativePath = Packages/JellyfinSDK; };
		PKG_BIN = {isa = XCLocalSwiftPackageReference; relativePath = Packages/BinaryDependencies; };
		PD_SDK = {isa = XCSwiftPackageProductDependency; package = PKG_SDK; productName = JellyfinAPI; };
		PD_BIN = {isa = XCSwiftPackageProductDependency; package = PKG_BIN; productName = SignalFFI; };
		CFG = {
			isa = XCBuildConfiguration;
			name = Debug;
			buildSettings = {
				PRODUCT_NAME = Demo;
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.demo;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				GENERATE_INFOPLIST_FILE = YES;
			};
		};
		CL = {isa = XCConfigurationList; buildConfigurations = (CFG); defaultConfigurationName = Debug; };
		TGT = {
			isa = PBXNativeTarget;
			name = Demo;
			productName = Demo;
			productReference = F_APP;
			productType = "com.apple.product-type.application";
			buildConfigurationList = CL;
			buildPhases = (SRCS);
			packageProductDependencies = (PD_SDK, PD_BIN);
		};
		PROJ = {
			isa = PBXProject;
			buildConfigurationList = CL;
			mainGroup = GRP;
			packageReferences = (PKG_SDK, PKG_BIN);
			targets = (TGT);
		};
	};
	rootObject = PROJ;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();

    // 1. Before SourcePackages resolution -> NeedsRemoteSpmResolve ONLY for LibSignalFFI
    //    (unreferenced `openapi-generator` and `swift-docc-plugin` do NOT block).
    let pre1 = preflight_direct_macos_eligibility(
        &repo,
        None,
        "Demo",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    match pre1 {
        DirectAutoPreflight::NeedsRemoteSpmResolve {
            project_kind,
            missing_identities,
        } => {
            assert_eq!(project_kind, LinuxProjectKind::XcodeProj);
            assert_eq!(missing_identities, vec!["LibSignalFFI".to_string()]);
        }
        other => panic!("expected NeedsRemoteSpmResolve([LibSignalFFI]), got {other:?}"),
    }

    // 2. Once `SourcePackages/artifacts/binarydependencies/LibSignalFFI/LibSignalFFI.xcframework`
    //    is materialized with a compatible iOS Simulator slice -> Eligible!
    let sp = td.path().join("SourcePackages");
    let xcf_dir = sp.join("artifacts/binarydependencies/LibSignalFFI/LibSignalFFI.xcframework");
    let slice_dir = xcf_dir.join("ios-arm64_x86_64-simulator");
    fs::create_dir_all(&slice_dir).unwrap();
    fs::write(slice_dir.join("libSignalFFI.a"), b"!<arch>\n").unwrap();
    fs::write(
        xcf_dir.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundlePackageType</key><string>XFWK</string>
<key>AvailableLibraries</key><array><dict>
  <key>LibraryIdentifier</key><string>ios-arm64_x86_64-simulator</string>
  <key>LibraryPath</key><string>libSignalFFI.a</string>
  <key>SupportedArchitectures</key><array><string>arm64</string><string>x86_64</string></array>
  <key>SupportedPlatform</key><string>ios</string>
  <key>SupportedPlatformVariant</key><string>simulator</string>
</dict></array>
</dict></plist>"#,
    )
    .unwrap();
    let pre2 = preflight_direct_macos_eligibility(
        &repo,
        None,
        "Demo",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[sp],
    );
    assert_eq!(
        pre2,
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj
        }
    );
}

#[test]
fn xcode16_sync_group_base_configuration_anchor_and_swift_version_normalization() {
    assert_eq!(normalize_xcode_swift_language_mode("6.2"), "6");
    assert_eq!(normalize_xcode_swift_language_mode("6.0"), "6");
    assert_eq!(normalize_xcode_swift_language_mode("5.10"), "5");
    assert_eq!(normalize_xcode_swift_language_mode("5.0"), "5");
    assert_eq!(normalize_xcode_swift_language_mode("4.2"), "4.2");
    assert_eq!(normalize_xcode_swift_language_mode("4.0"), "4");

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(repo.join("xcconfig")).unwrap();
    fs::create_dir_all(repo.join("App.xcodeproj")).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(repo.join("Sources/App.swift"), "import Foundation\n").unwrap();
    // Optional `#include? "../../Outside.xcconfig"` escapes repo root and must be skipped cleanly.
    fs::write(
        repo.join("xcconfig/Project.xcconfig"),
        "#include? \"../../SharedXcodeSettings/ProjectSettings.xcconfig\"\nSWIFT_VERSION = 6.2\nIPHONEOS_DEPLOYMENT_TARGET = 18.0\n",
    )
    .unwrap();
    fs::write(
        repo.join("xcconfig/Target.xcconfig"),
        "PRODUCT_BUNDLE_IDENTIFIER = com.example.syncanchor\nPRODUCT_MODULE_NAME = SyncAnchorApp\n",
    )
    .unwrap();

    let pbx = r#"// !$*UTF8*$!
{
    archiveVersion = 1;
    objectVersion = 77;
    objects = {
        PROJ = {
            isa = PBXProject;
            buildConfigurationList = PCONF_LIST;
            mainGroup = MAIN_GRP;
            targets = (TGT_APP);
        };
        MAIN_GRP = {
            isa = PBXGroup;
            children = (SYNC_XC, SRC_FILE);
            sourceTree = "<group>";
        };
        SYNC_XC = {
            isa = PBXFileSystemSynchronizedRootGroup;
            path = xcconfig;
            sourceTree = "<group>";
        };
        SRC_FILE = {
            isa = PBXFileReference;
            path = Sources/App.swift;
            sourceTree = "<group>";
        };
        BF_SRC = { isa = PBXBuildFile; fileRef = SRC_FILE; };
        PH_SRC = { isa = PBXSourcesBuildPhase; files = (BF_SRC); };
        TGT_APP = {
            isa = PBXNativeTarget;
            name = App;
            productName = App;
            productType = "com.apple.product-type.application";
            buildConfigurationList = TCONF_LIST;
            buildPhases = (PH_SRC);
        };
        PCONF_LIST = { isa = XCConfigurationList; buildConfigurations = (PCONF_DBG); defaultConfigurationName = Debug; };
        PCONF_DBG = {
            isa = XCBuildConfiguration;
            name = Debug;
            baseConfigurationReferenceAnchor = SYNC_XC;
            baseConfigurationReferenceRelativePath = Project.xcconfig;
            buildSettings = {};
        };
        TCONF_LIST = { isa = XCConfigurationList; buildConfigurations = (TCONF_DBG); defaultConfigurationName = Debug; };
        TCONF_DBG = {
            isa = XCBuildConfiguration;
            name = Debug;
            baseConfigurationReferenceAnchor = SYNC_XC;
            baseConfigurationReferenceRelativePath = Target.xcconfig;
            buildSettings = {};
        };
    };
    rootObject = PROJ;
}
"#;
    let pbx_path = repo.join("App.xcodeproj/project.pbxproj");
    fs::write(&pbx_path, pbx).unwrap();

    let proj = crate::pbxproj_build::PbxProject::parse_xcodeproj_for_platform(
        &pbx_path,
        "Debug",
        ApplePlatform::IosSimulator,
        Some("18.0"),
    )
    .expect("Xcode 16 baseConfigurationReferenceAnchor xcconfig must parse cleanly");
    let app = proj.targets.iter().find(|t| t.name == "App").unwrap();
    assert_eq!(
        app.build_settings.get("SWIFT_VERSION").map(String::as_str),
        Some("6.2")
    );
    assert_eq!(app.bundle_id, "com.example.syncanchor");
    assert_eq!(app.module_name, "SyncAnchorApp");
    assert_eq!(app.deployment_target, "18.0");
}

#[test]
fn spm_target_deployment_target_honors_package_platforms_and_clamps_floor() {
    let mut spec = crate::spm_graph::ResolvedSpmTarget {
        key: "pkg::Core".into(),
        package_identity: "pkg".into(),
        package_name: "Pkg".into(),
        package_root: PathBuf::from("/tmp/pkg"),
        name: "Core".into(),
        module_name: "Core".into(),
        target_type: crate::spm_graph::SpmTargetType::Regular,
        target_dir: PathBuf::from("/tmp/pkg/Sources/Core"),
        public_headers_dir: None,
        sources: Vec::new(),
        resources: Vec::new(),
        copy_resources: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        dependency_keys: Vec::new(),
        has_unrepresented_host_deps: false,
        plugin_usages: Vec::new(),
        swift_language_mode: "5".into(),
        deployment_target: Some("13.0".into()),
        package_access: true,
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
    assert_eq!(
        spm_build::resolve_spm_target_min_os(&spec, "17.0", ApplePlatform::IosSimulator, true),
        "13.0"
    );
    spec.deployment_target = Some("9.0".into());
    assert_eq!(
        spm_build::resolve_spm_target_min_os(&spec, "17.0", ApplePlatform::IosSimulator, true),
        "12.0"
    );
    spec.deployment_target = None;
    assert_eq!(
        spm_build::resolve_spm_target_min_os(&spec, "17.0", ApplePlatform::IosSimulator, true),
        "12.0"
    );
    assert_eq!(
        spm_build::resolve_spm_target_min_os(&spec, "17.0", ApplePlatform::IosSimulator, false),
        "17.0"
    );
    // SDK ValidDeploymentTargets[0] (e.g. iOS 15.0 on Xcode 27) clamps older package floors.
    spec.deployment_target = Some("13.0".into());
    assert_eq!(
        spm_build::resolve_spm_target_min_os_with_sdk_floor(
            &spec,
            "17.0",
            ApplePlatform::IosSimulator,
            true,
            Some("15.0")
        ),
        "15.0"
    );
}

#[cfg(unix)]
#[test]
fn spm_resource_copy_dereferences_confined_symlinks_and_rejects_escaping_symlinks() {
    let td = tempfile::tempdir().unwrap();
    let pkg = td.path().join("SDWebImage");
    let shared = pkg.join("WebImage/PrivacyInfo.xcprivacy");
    let linked = pkg.join("SDWebImage/PrivacyInfo.xcprivacy");
    fs::create_dir_all(shared.parent().unwrap()).unwrap();
    fs::create_dir_all(linked.parent().unwrap()).unwrap();
    fs::write(&shared, b"<plist/>").unwrap();
    std::os::unix::fs::symlink("../WebImage/PrivacyInfo.xcprivacy", &linked).unwrap();

    let out_file = td.path().join("bundle/PrivacyInfo.xcprivacy");
    spm_target::copy_spm_resource_dereferencing_symlinks(&linked, &out_file, &pkg).unwrap();
    let meta = fs::symlink_metadata(&out_file).unwrap();
    assert!(
        !meta.file_type().is_symlink() && meta.is_file(),
        "copied bundle resource must be a dereferenced regular file, not a bundle-escaping symlink"
    );
    assert_eq!(fs::read(&out_file).unwrap(), b"<plist/>");

    // Symlink escaping package_root must fail closed.
    let outside = td.path().join("outside.txt");
    fs::write(&outside, b"secret").unwrap();
    let evil = pkg.join("SDWebImage/evil.txt");
    std::os::unix::fs::symlink(&outside, &evil).unwrap();
    assert!(
        spm_target::copy_spm_resource_dereferencing_symlinks(
            &evil,
            &td.path().join("bundle/evil.txt"),
            &pkg
        )
        .is_err(),
        "symlink escaping package_root must be rejected"
    );
}

#[test]
fn dynamic_xcframework_incremental_staging_digest_and_signing_skip_guard() {
    let td = tempfile::tempdir().unwrap();
    let fw_dir = td
        .path()
        .join("WebRTC.xcframework/ios-arm64_x86_64-simulator/WebRTC.framework");
    fs::create_dir_all(fw_dir.join("_CodeSignature")).unwrap();
    let bin = fw_dir.join("WebRTC");
    let info = fw_dir.join("Info.plist");
    fs::write(&bin, b"fake-macho-v1").unwrap();
    fs::write(&info, b"<plist>v1</plist>").unwrap();
    fs::write(fw_dir.join("_CodeSignature/CodeResources"), b"sig-1").unwrap();

    let slice = crate::xcframework::ResolvedXcFrameworkSlice {
        xcframework_name: "WebRTC".into(),
        xcframework_dir: td.path().join("WebRTC.xcframework"),
        slice_dir: fw_dir.parent().unwrap().to_path_buf(),
        library_path: fw_dir.clone(),
        binary_path: bin.clone(),
        binary_rel_in_framework: Some(PathBuf::from("WebRTC")),
        headers_dir: None,
        modulemap_path: None,
        swiftmodule_search_dir: None,
        framework_name: Some("WebRTC".into()),
        linkage: crate::xcframework::XcFrameworkLinkage::DynamicFramework,
        companion_bundles: Vec::new(),
        info: crate::xcframework::XcFrameworkSliceInfo {
            library_identifier: "ios-arm64_x86_64-simulator".into(),
            library_path: "WebRTC.framework".into(),
            binary_path: None,
            headers_path: None,
            bitcode_symbol_maps_path: None,
            debug_symbols_path: None,
            supported_architectures: vec!["arm64".into()],
            supported_platform: "ios".into(),
            supported_platform_variant: Some("simulator".into()),
        },
    };

    let stat_cache = StatHashCache::load(&td.path().join("sc1"));
    let d1 = app_bundle::staged_dynamic_xcframework_digest(&slice, "arm64", &stat_cache).unwrap();

    // Mutating `_CodeSignature` inside the source xcframework does not alter the staged digest.
    fs::write(fw_dir.join("_CodeSignature/CodeResources"), b"sig-2").unwrap();
    let stat_cache2 = StatHashCache::load(&td.path().join("sc2"));
    let d1_sig =
        app_bundle::staged_dynamic_xcframework_digest(&slice, "arm64", &stat_cache2).unwrap();
    assert_eq!(d1, d1_sig);

    // Changing target arch or Info.plist or binary invalidates the staged digest.
    let d_arch =
        app_bundle::staged_dynamic_xcframework_digest(&slice, "x86_64", &stat_cache2).unwrap();
    assert_ne!(d1, d_arch);

    fs::write(&info, b"<plist>v2</plist>").unwrap();
    let stat_cache3 = StatHashCache::load(&td.path().join("sc3"));
    let d_info =
        app_bundle::staged_dynamic_xcframework_digest(&slice, "arm64", &stat_cache3).unwrap();
    assert_ne!(d1, d_info);

    // Signing skip guard must never skip when any bundle component changed.
    let base_skip = app_bundle::HostAppSignSkipInput {
        prev_signed_digest: "abc",
        bundle_digest: "abc",
        code_resources_exists: true,
        pre_res_mutated_non_exec: false,
        nested_changed: false,
        resources_changed: false,
        info_changed: false,
        binary_changed: false,
    };
    assert!(app_bundle::should_skip_host_app_signing(&base_skip));
    assert!(!app_bundle::should_skip_host_app_signing(
        &app_bundle::HostAppSignSkipInput {
            nested_changed: true,
            ..base_skip
        }
    ));
    assert!(!app_bundle::should_skip_host_app_signing(
        &app_bundle::HostAppSignSkipInput {
            resources_changed: true,
            ..base_skip
        }
    ));
    assert!(!app_bundle::should_skip_host_app_signing(
        &app_bundle::HostAppSignSkipInput {
            info_changed: true,
            ..base_skip
        }
    ));
    assert!(!app_bundle::should_skip_host_app_signing(
        &app_bundle::HostAppSignSkipInput {
            binary_changed: true,
            ..base_skip
        }
    ));
    assert!(!app_bundle::should_skip_host_app_signing(
        &app_bundle::HostAppSignSkipInput {
            prev_signed_digest: "",
            bundle_digest: "",
            ..base_skip
        }
    ));
}

#[test]
fn cached_synthesized_c_modulemap_shares_canonical_path_across_worktrees() {
    let td = tempfile::tempdir().unwrap();
    let shared_hdr = td
        .path()
        .join("SourcePackages/checkouts/cocoalumberjack/include");
    fs::create_dir_all(&shared_hdr).unwrap();
    fs::write(shared_hdr.join("DDLog.h"), b"void dd_log(void);\n").unwrap();

    let cache_dir = td.path().join("direct-cas");
    let (mm1, synth1) = crate::spm_macros::ensure_or_synthesize_c_modulemap_cached(
        "CocoaLumberjack",
        &shared_hdr,
        &cache_dir,
    )
    .unwrap();
    let (mm2, synth2) = crate::spm_macros::ensure_or_synthesize_c_modulemap_cached(
        "CocoaLumberjack",
        &shared_hdr,
        &cache_dir,
    )
    .unwrap();
    assert!(synth1 && synth2);
    assert_eq!(mm1, mm2);
    assert!(
        mm1.starts_with(cache_dir.join("spm-mm")),
        "synthesized modulemap should live in worktree-independent spm-mm CAS dir: {}",
        mm1.display()
    );

    // Restoring into two distinct worktree `out_dir`s via `spm_artifact_from_dir` yields the
    // exact same canonical modulemap path (zero per-worktree duplicate umbrella collisions).
    let out_wt1 = td.path().join("dd/wt1/direct-build/local-spm/cl");
    let out_wt2 = td.path().join("dd/wt2/direct-build/local-spm/cl");
    fs::create_dir_all(&out_wt1).unwrap();
    fs::create_dir_all(&out_wt2).unwrap();
    let meta = CachedSpmTargetMeta {
        key: "k1".into(),
        module_name: "CocoaLumberjack".into(),
        has_archive: false,
        has_swiftmodule: false,
        modulemap_rel: None,
        synthesized_modulemap: true,
        resource_bundle_name: None,
        has_cxx: false,
        has_objc: false,
        archive_digest: None,
        swiftmodule_digest: None,
        abi_pruned: false,
        diagnostics: Vec::new(),
    };
    let spec = crate::spm_graph::ResolvedSpmTarget {
        key: "cocoalumberjack::CocoaLumberjack".into(),
        package_name: "CocoaLumberjack".into(),
        package_identity: "cocoalumberjack".into(),
        package_root: shared_hdr.parent().unwrap().to_path_buf(),
        name: "CocoaLumberjack".into(),
        module_name: "CocoaLumberjack".into(),
        target_type: crate::spm_graph::SpmTargetType::Regular,
        target_dir: shared_hdr.clone(),
        sources: Vec::new(),
        public_headers_dir: Some(shared_hdr.clone()),
        header_search_dirs: Vec::new(),
        resources: Vec::new(),
        copy_resources: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        dependency_keys: Vec::new(),
        has_unrepresented_host_deps: false,
        swift_flags: Vec::new(),
        c_flags: Vec::new(),
        cxx_flags: Vec::new(),
        linker_frameworks: Vec::new(),
        linker_libraries: Vec::new(),
        swift_language_mode: "5".into(),
        deployment_target: None,
        package_access: false,
        c_language_standard: None,
        cxx_language_standard: None,
        binary_xcframework_path: None,
        system_modulemap_path: None,
        plugin_usages: Vec::new(),
    };
    let art1 = spm_artifact_from_dir(
        &out_wt1,
        &cache_dir,
        &meta,
        &spec,
        SpmArtifactExtras {
            macro_plugins: Vec::new(),
            xcframeworks: Vec::new(),
            linker_frameworks: Vec::new(),
            linker_libraries: Vec::new(),
            hot_entry: None,
        },
    )
    .unwrap();
    let art2 = spm_artifact_from_dir(
        &out_wt2,
        &cache_dir,
        &meta,
        &spec,
        SpmArtifactExtras {
            macro_plugins: Vec::new(),
            xcframeworks: Vec::new(),
            linker_frameworks: Vec::new(),
            linker_libraries: Vec::new(),
            hot_entry: None,
        },
    )
    .unwrap();
    assert_eq!(art1.modulemap_path.as_ref(), Some(&mm1));
    assert_eq!(art2.modulemap_path.as_ref(), Some(&mm1));
    assert!(!out_wt1.join("module.modulemap").exists());
    assert!(!out_wt2.join("module.modulemap").exists());
}

#[test]
fn cross_worktree_cas_keys_match_for_sibling_local_spm_and_direct_build_headers() {
    let td = tempfile::tempdir().unwrap();
    let wt1 = td.path().join("wt1");
    let wt2 = td.path().join("worktree-two-longer-name");
    let dd1 = td
        .path()
        .join("dd/wt1-1111/direct-build/targets/ios-simulator/SignalServiceKit/swift-inc/gen");
    let dd2 = td
        .path()
        .join("dd/wt2-2222/direct-build/targets/ios-simulator/SignalServiceKit/swift-inc/gen");
    for (wt, dd) in [(&wt1, &dd1), (&wt2, &dd2)] {
        fs::create_dir_all(wt.join("Modules/RSCore/Sources/RSCoreObjC/include")).unwrap();
        fs::create_dir_all(wt.join("Modules/RSWeb/Sources/RSWeb")).unwrap();
        fs::create_dir_all(wt.join("App")).unwrap();
        fs::create_dir_all(dd).unwrap();
        fs::write(
            wt.join("Modules/RSCore/Sources/RSCoreObjC/include/RSCore.h"),
            b"int rscore(void);\n",
        )
        .unwrap();
        fs::write(
            wt.join("Modules/RSWeb/Sources/RSWeb/Web.swift"),
            b"import Foundation\npublic let webVersion = 1\n",
        )
        .unwrap();
        fs::write(wt.join("App/UI.swift"), b"import Foundation\nlet u = 1\n").unwrap();
        fs::write(
            wt.join("App/Bridge.m"),
            b"#import <Foundation/Foundation.h>\n",
        )
        .unwrap();
        fs::write(dd.join("SignalServiceKit-Swift.h"), b"// generated\n").unwrap();
    }

    let stat_cache = StatHashCache::load(&td.path().join("sc"));
    let hdr_cache = Mutex::new(BTreeMap::new());
    let tc_domain = [0x33u8; 32];
    let tuning = SpmBuildTuning::from_build_settings(&BTreeMap::new(), true, "arm64");

    // 1. Sibling local SwiftPM package (`Modules/RSWeb`) importing `Modules/RSCore` C headers.
    let make_rsweb = |wt: &Path| {
        let pkg_root = wt.join("Modules/RSWeb");
        let src = crate::pbxproj_build::PbxSourceFile {
            path: pkg_root.join("Sources/RSWeb/Web.swift"),
            language: crate::pbxproj_build::SourceLanguage::Swift,
            compiler_flags: Vec::new(),
        };
        let sib_hdr = wt.join("Modules/RSCore/Sources/RSCoreObjC/include");
        let spec = crate::spm_graph::ResolvedSpmTarget {
            key: "rsweb::RSWeb".into(),
            package_name: "RSWeb".into(),
            package_identity: "rsweb".into(),
            package_root: pkg_root.clone(),
            name: "RSWeb".into(),
            module_name: "RSWeb".into(),
            target_type: crate::spm_graph::SpmTargetType::Regular,
            target_dir: pkg_root.join("Sources/RSWeb"),
            sources: vec![src],
            public_headers_dir: None,
            header_search_dirs: Vec::new(),
            resources: Vec::new(),
            copy_resources: Vec::new(),
            core_data_models: Vec::new(),
            core_data_mapping_models: Vec::new(),
            dependency_keys: Vec::new(),
            has_unrepresented_host_deps: false,
            swift_flags: Vec::new(),
            c_flags: vec![format!("-I{}", sib_hdr.display())],
            cxx_flags: Vec::new(),
            linker_frameworks: Vec::new(),
            linker_libraries: Vec::new(),
            swift_language_mode: "6".into(),
            deployment_target: None,
            package_access: true,
            c_language_standard: None,
            cxx_language_standard: None,
            binary_xcframework_path: None,
            system_modulemap_path: None,
            plugin_usages: Vec::new(),
        };
        (spec, vec![sib_hdr])
    };
    let (s1, h1) = make_rsweb(&wt1);
    let (s2, h2) = make_rsweb(&wt2);
    let srcs1 = vec![("Sources/RSWeb/Web.swift".to_string(), &s1.sources[0])];
    let srcs2 = vec![("Sources/RSWeb/Web.swift".to_string(), &s2.sources[0])];
    let (k1, _) = compute_spm_target_cache_key(
        &SpmTargetKeyInputs {
            tc_domain: &tc_domain,
            xcode_product_build: "16F6",
            spec: &s1,
            repo_root: Some(&wt1),
            package_c99: "rsweb",
            is_debug: true,
            enable_spm_testing: false,
            enable_spm_hot_ready: false,
            uses_testing_frameworks: false,
            use_single_fe_wmo: false,
            tuning: &tuning,
            swift_xcc_flags: &[],
            target_macros: &[],
            target_xcframeworks: &[],
            dep_arts: &[],
            hdr_dirs: &h1,
            sorted_sources: &srcs1,
            plugin_generated_swift: &[],
            has_declared_resources: false,
        },
        None,
        &stat_cache,
        &hdr_cache,
    )
    .unwrap();
    let (k2, _) = compute_spm_target_cache_key(
        &SpmTargetKeyInputs {
            tc_domain: &tc_domain,
            xcode_product_build: "16F6",
            spec: &s2,
            repo_root: Some(&wt2),
            package_c99: "rsweb",
            is_debug: true,
            enable_spm_testing: false,
            enable_spm_hot_ready: false,
            uses_testing_frameworks: false,
            use_single_fe_wmo: false,
            tuning: &tuning,
            swift_xcc_flags: &[],
            target_macros: &[],
            target_xcframeworks: &[],
            dep_arts: &[],
            hdr_dirs: &h2,
            sorted_sources: &srcs2,
            plugin_generated_swift: &[],
            has_declared_resources: false,
        },
        None,
        &stat_cache,
        &hdr_cache,
    )
    .unwrap();
    assert_eq!(
        k1, k2,
        "local SPM package depending on sibling local package headers must share CAS key across worktrees"
    );

    // 2. Downstream Xcode target receiving upstream `direct-build/.../swift-inc/gen` headers.
    let dummy_tc = synthetic_test_toolchain(td.path(), None);
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &dummy_tc,
        tc_domain: Some(&tc_domain),
        cache_dir: td.path(),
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
    let (sw1, _) = compute_swift_target_cache_key_fast(
        &SwiftKeyInputs {
            tag: b"t\0",
            source_root: &wt1,
            flags: &[],
            application_extension_api_only: false,
            objc_header_name: None,
            macro_digests: &[],
            bridging_header: None,
            dep_swiftmodules: &[],
            dep_modulemaps: &[],
            header_dirs: std::slice::from_ref(&dd1),
            swift_files: std::slice::from_ref(&wt1.join("App/UI.swift")),
            underlying_module_digest: None,
            dep_frameworks_digest: None,
            xcframework_digests: &[],
            llvm_lto: LlvmLtoMode::Off,
        },
        None,
        &ctx,
    )
    .unwrap();
    let (sw2, _) = compute_swift_target_cache_key_fast(
        &SwiftKeyInputs {
            tag: b"t\0",
            source_root: &wt2,
            flags: &[],
            application_extension_api_only: false,
            objc_header_name: None,
            macro_digests: &[],
            bridging_header: None,
            dep_swiftmodules: &[],
            dep_modulemaps: &[],
            header_dirs: std::slice::from_ref(&dd2),
            swift_files: std::slice::from_ref(&wt2.join("App/UI.swift")),
            underlying_module_digest: None,
            dep_frameworks_digest: None,
            xcframework_digests: &[],
            llvm_lto: LlvmLtoMode::Off,
        },
        None,
        &ctx,
    )
    .unwrap();
    assert_eq!(
        sw1, sw2,
        "Xcode Swift target CAS key must match across worktrees despite different direct-build/ derived-data roots"
    );

    let c_hdr1 =
        fingerprint_header_dirs_memoized(std::slice::from_ref(&dd1), &wt1, &hdr_cache, &stat_cache);
    let c_hdr2 =
        fingerprint_header_dirs_memoized(std::slice::from_ref(&dd2), &wt2, &hdr_cache, &stat_cache);
    assert_eq!(c_hdr1, c_hdr2);
    let ck1 = compute_c_file_cache_key(
        &wt1.join("App/Bridge.m"),
        &wt1,
        &["-I".into(), dd1.display().to_string()],
        &tc_domain,
        &c_hdr1,
        Some(&stat_cache),
    )
    .unwrap();
    let ck2 = compute_c_file_cache_key(
        &wt2.join("App/Bridge.m"),
        &wt2,
        &["-I".into(), dd2.display().to_string()],
        &tc_domain,
        &c_hdr2,
        Some(&stat_cache),
    )
    .unwrap();
    assert_eq!(
        ck1, ck2,
        "Clang C/ObjC CAS key must match across worktrees when -I references direct-build/.../gen"
    );
}

#[test]
fn layer1_native_rules_subproject_merge_and_layer2_hybrid_delegation_preflight() {
    let td = tempfile::tempdir().unwrap();

    // 1. Layer 1 native resources: `.mlmodel`, `.scnassets`, `.spriteatlas`, `.s` assembly,
    //    App Clip / XPC / Messages / WatchApp2 product types.
    let l1_repo = td.path().join("Layer1Repo");
    let l1_xp = l1_repo.join("Demo.xcodeproj");
    fs::create_dir_all(&l1_xp).unwrap();
    fs::create_dir_all(l1_repo.join("Sources")).unwrap();
    fs::create_dir_all(l1_repo.join("Resources/Scenes.scnassets")).unwrap();
    fs::create_dir_all(l1_repo.join("Resources/Sprites.spriteatlas")).unwrap();
    fs::write(l1_repo.join("Sources/Main.swift"), "import Foundation\n").unwrap();
    fs::write(l1_repo.join("Sources/Helper.s"), ".text\n").unwrap();
    fs::write(l1_repo.join("Resources/Model.mlmodel"), "ml").unwrap();
    fs::write(l1_repo.join("Resources/Scenes.scnassets/hero.scn"), "scn").unwrap();
    fs::write(
        l1_repo.join("Resources/Sprites.spriteatlas/icon.png"),
        "png",
    )
    .unwrap();

    let l1_pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F_SW = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/Main.swift; sourceTree = "<group>"; };
		F_ASM = {isa = PBXFileReference; lastKnownFileType = sourcecode.asm; path = Sources/Helper.s; sourceTree = "<group>"; };
		F_ML = {isa = PBXFileReference; lastKnownFileType = file.mlmodel; path = Resources/Model.mlmodel; sourceTree = "<group>"; };
		F_SCN = {isa = PBXFileReference; lastKnownFileType = wrapper.scnassets; path = Resources/Scenes.scnassets; sourceTree = "<group>"; };
		F_SPR = {isa = PBXFileReference; lastKnownFileType = folder.spriteatlas; path = Resources/Sprites.spriteatlas; sourceTree = "<group>"; };
		B_SW = {isa = PBXBuildFile; fileRef = F_SW; };
		B_ASM = {isa = PBXBuildFile; fileRef = F_ASM; };
		B_ML = {isa = PBXBuildFile; fileRef = F_ML; };
		B_SCN = {isa = PBXBuildFile; fileRef = F_SCN; };
		B_SPR = {isa = PBXBuildFile; fileRef = F_SPR; };
		GRP = {isa = PBXGroup; children = (F_SW, F_ASM, F_ML, F_SCN, F_SPR,); sourceTree = "<group>"; };
		SRC = {isa = PBXSourcesBuildPhase; files = (B_SW, B_ASM, B_ML,); };
		RES = {isa = PBXResourcesBuildPhase; files = (B_SCN, B_SPR,); };
		CFG = {isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = Demo; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.layer1; GENERATE_INFOPLIST_FILE = YES; }; };
		CL = {isa = XCConfigurationList; buildConfigurations = (CFG,); defaultConfigurationName = Debug; };
		APP = {isa = PBXNativeTarget; name = Demo; productName = Demo; productType = "com.apple.product-type.application"; buildConfigurationList = CL; buildPhases = (SRC, RES,); dependencies = (); };
		PROJ = {isa = PBXProject; buildConfigurationList = CL; mainGroup = GRP; targets = (APP,); };
	};
	rootObject = PROJ;
}
"#;
    fs::write(l1_xp.join("project.pbxproj"), l1_pbx).unwrap();
    let parsed_l1 = PbxProject::parse_xcodeproj(&l1_xp, "Debug").unwrap();
    let app_l1 = parsed_l1.select_application_target(Some("Demo")).unwrap();
    assert_eq!(app_l1.sources.len(), 2, "Main.swift + Helper.s assembly");
    assert_eq!(app_l1.ml_models.len(), 1);
    assert_eq!(app_l1.scn_assets.len(), 1);
    assert_eq!(app_l1.sprite_atlases.len(), 1);
    let l1_verdict = preflight_direct_macos_eligibility(
        &l1_repo,
        None,
        "Demo",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    if super::toolchain::developer_dir_has_coremlc(None)
        && super::toolchain::developer_dir_has_scntool(None)
    {
        assert_eq!(
            l1_verdict,
            DirectAutoPreflight::Eligible {
                project_kind: LinuxProjectKind::XcodeProj,
            },
            "Layer 1 native rules (.mlmodel, .scnassets, .spriteatlas, .s) must be Eligible on macOS"
        );
    }

    assert!(is_direct_macos_supported_dep_product_type(
        "com.apple.product-type.application.on-demand-install-capable"
    ));
    assert!(!is_direct_macos_supported_dep_product_type(
        "com.apple.product-type.xpc-service"
    ));
    assert!(is_direct_macos_supported_dep_product_type(
        "com.apple.product-type.application.messages"
    ));
    assert!(is_direct_macos_supported_dep_product_type(
        "com.apple.product-type.application.watchapp2"
    ));
    assert!(!is_direct_macos_supported_dep_product_type(
        "com.apple.product-type.watchkit2-extension"
    ));
    assert!(is_direct_macos_supported_dep_product_type(
        "com.apple.product-type.bundle.ui-testing"
    ));

    // 2. Recursive sub-`.xcodeproj` (`wrapper.pb-project`) merging.
    let sub_repo = td.path().join("SubProjRepo");
    let sub_xp = sub_repo.join("SubLib/SubLib.xcodeproj");
    let main_xp = sub_repo.join("MainApp.xcodeproj");
    fs::create_dir_all(&sub_xp).unwrap();
    fs::create_dir_all(&main_xp).unwrap();
    fs::create_dir_all(sub_repo.join("SubLib/Sources")).unwrap();
    fs::create_dir_all(sub_repo.join("Sources")).unwrap();
    fs::write(
        sub_repo.join("SubLib/Sources/Sub.swift"),
        "public func subVal() -> Int { 42 }\n",
    )
    .unwrap();
    fs::write(sub_repo.join("Sources/Main.swift"), "import Foundation\n").unwrap();
    fs::write(
        sub_xp.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F_SUB = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/Sub.swift; sourceTree = "<group>"; };
		B_SUB = {isa = PBXBuildFile; fileRef = F_SUB; };
		GRP = {isa = PBXGroup; children = (F_SUB,); sourceTree = "<group>"; };
		SRC = {isa = PBXSourcesBuildPhase; files = (B_SUB,); };
		CFG = {isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = SubLib; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.sublib; GENERATE_INFOPLIST_FILE = YES; }; };
		CL = {isa = XCConfigurationList; buildConfigurations = (CFG,); defaultConfigurationName = Debug; };
		FW = {isa = PBXNativeTarget; name = SubLib; productName = SubLib; productType = "com.apple.product-type.framework"; buildConfigurationList = CL; buildPhases = (SRC,); dependencies = (); };
		PROJ = {isa = PBXProject; buildConfigurationList = CL; mainGroup = GRP; targets = (FW,); };
	};
	rootObject = PROJ;
}
"#,
    )
    .unwrap();
    fs::write(
        main_xp.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F_APP = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/Main.swift; sourceTree = "<group>"; };
		F_SUBPROJ = {isa = PBXFileReference; lastKnownFileType = "wrapper.pb-project"; path = SubLib/SubLib.xcodeproj; sourceTree = "<group>"; };
		B_APP = {isa = PBXBuildFile; fileRef = F_APP; };
		GRP = {isa = PBXGroup; children = (F_APP, F_SUBPROJ,); sourceTree = "<group>"; };
		SRC = {isa = PBXSourcesBuildPhase; files = (B_APP,); };
		CFG = {isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = MainApp; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.mainapp; GENERATE_INFOPLIST_FILE = YES; }; };
		CL = {isa = XCConfigurationList; buildConfigurations = (CFG,); defaultConfigurationName = Debug; };
		PX = {isa = PBXContainerItemProxy; containerPortal = F_SUBPROJ; proxyType = 1; remoteGlobalIDString = FW; remoteInfo = SubLib; };
		DEP = {isa = PBXTargetDependency; name = SubLib; targetProxy = PX; };
		APP = {isa = PBXNativeTarget; name = MainApp; productName = MainApp; productType = "com.apple.product-type.application"; buildConfigurationList = CL; buildPhases = (SRC,); dependencies = (DEP,); };
		PROJ = {isa = PBXProject; buildConfigurationList = CL; mainGroup = GRP; targets = (APP,); };
	};
	rootObject = PROJ;
}
"#,
    )
    .unwrap();
    let merged_sub = crate::pbxproj_build::parse_xcodeproj_with_subprojects_graph(
        &main_xp,
        Some(&sub_repo),
        |xp, confine| {
            PbxProject::parse_xcodeproj_for_platform_confined(
                xp,
                "Debug",
                ApplePlatform::IosSimulator,
                Some("18.0"),
                &BTreeMap::new(),
                confine,
            )
        },
    )
    .unwrap();
    assert!(
        merged_sub.targets.iter().any(|t| t.name == "MainApp"),
        "MainApp target must be present"
    );
    assert!(
        merged_sub.targets.iter().any(|t| t.name == "SubLib"),
        "SubLib target from nested subproject must be merged"
    );
    assert_eq!(
        preflight_direct_macos_eligibility(
            &sub_repo,
            None,
            "MainApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        }
    );

    // 3. Layer 2 Per-Target Hybrid Delegation: an exotic unsupported resource on a dependency
    //    framework target stays Eligible (delegating ONLY that dependency target) instead of
    //    failing the whole project, while the same unsupported resource on the main app still
    //    falls back cleanly.
    let hyb_repo = td.path().join("HybridRepo");
    let hyb_xp = hyb_repo.join("Hybrid.xcodeproj");
    fs::create_dir_all(&hyb_xp).unwrap();
    fs::create_dir_all(hyb_repo.join("Sources")).unwrap();
    fs::write(hyb_repo.join("Sources/App.swift"), "import Foundation\n").unwrap();
    fs::write(hyb_repo.join("Sources/Exotic.swift"), "public let x = 1\n").unwrap();
    fs::write(hyb_repo.join("Sources/Scene.rcproject"), "rc").unwrap();
    fs::write(
        hyb_xp.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		F_APP = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/App.swift; sourceTree = "<group>"; };
		F_EX = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/Exotic.swift; sourceTree = "<group>"; };
		F_RC = {isa = PBXFileReference; lastKnownFileType = file.rcproject; path = Sources/Scene.rcproject; sourceTree = "<group>"; };
		B_APP = {isa = PBXBuildFile; fileRef = F_APP; };
		B_EX = {isa = PBXBuildFile; fileRef = F_EX; };
		B_RC = {isa = PBXBuildFile; fileRef = F_RC; };
		GRP = {isa = PBXGroup; children = (F_APP, F_EX, F_RC,); sourceTree = "<group>"; };
		SRC_APP = {isa = PBXSourcesBuildPhase; files = (B_APP,); };
		SRC_EX = {isa = PBXSourcesBuildPhase; files = (B_EX, B_RC,); };
		CFG_APP = {isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = Hybrid; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.hybrid; GENERATE_INFOPLIST_FILE = YES; }; };
		CFG_EX = {isa = XCBuildConfiguration; name = Debug; buildSettings = { PRODUCT_NAME = ExoticKit; PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.exotic; GENERATE_INFOPLIST_FILE = YES; }; };
		CL_APP = {isa = XCConfigurationList; buildConfigurations = (CFG_APP,); defaultConfigurationName = Debug; };
		CL_EX = {isa = XCConfigurationList; buildConfigurations = (CFG_EX,); defaultConfigurationName = Debug; };
		DEP_EX = {isa = PBXTargetDependency; target = FW_EX; };
		FW_EX = {isa = PBXNativeTarget; name = ExoticKit; productName = ExoticKit; productType = "com.apple.product-type.framework"; buildConfigurationList = CL_EX; buildPhases = (SRC_EX,); dependencies = (); };
		APP = {isa = PBXNativeTarget; name = Hybrid; productName = Hybrid; productType = "com.apple.product-type.application"; buildConfigurationList = CL_APP; buildPhases = (SRC_APP,); dependencies = (DEP_EX,); };
		PROJ = {isa = PBXProject; buildConfigurationList = CL_APP; mainGroup = GRP; targets = (FW_EX, APP,); };
	};
	rootObject = PROJ;
}
"#,
    )
    .unwrap();
    assert_eq!(
        preflight_direct_macos_eligibility(
            &hyb_repo,
            None,
            "Hybrid",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj,
        },
        "exotic dependency framework must be eligible via Layer 2 per-target hybrid delegation"
    );
    assert!(
        matches!(
            preflight_direct_macos_eligibility(
                &hyb_repo,
                None,
                "Hybrid",
                ApplePlatform::IosSimulator,
                "Debug",
                "build",
                true,
                false,
                false,
                &[],
            ),
            DirectAutoPreflight::Fallback { .. }
        ),
        "untrusted PR must never invoke Layer 2 xcodebuild delegation"
    );
}

#[test]
fn preflight_xcodegen_reports_explicit_fallback_when_developer_dir_lacks_layer1_tools() {
    let td = tempfile::tempdir().unwrap();
    let empty_dev_dir = td.path().join("EmptyDeveloper");
    fs::create_dir_all(&empty_dev_dir).unwrap();

    let make_repo = |name: &str, extra_files: &[(&str, &str)]| -> PathBuf {
        let dir = td.path().join(name);
        fs::create_dir_all(dir.join("Sources")).unwrap();
        fs::write(dir.join("Sources/App.swift"), "print(\"hi\")\n").unwrap();
        for (rel, body) in extra_files {
            let p = dir.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&p, body).unwrap();
        }
        fs::write(
            dir.join("project.yml"),
            "name: Demo\ntargets:\n  Demo:\n    type: application\n    platform: iOS\n    sources: [Sources]\n    settings:\n      base:\n        PRODUCT_BUNDLE_IDENTIFIER: com.example.demo\n",
        )
        .unwrap();
        dir
    };

    for (name, rel, body, expect_tool) in [
        (
            "intent_repo",
            "Sources/Actions.intentdefinition",
            "<plist/>",
            "intentbuilderc",
        ),
        (
            "ml_repo",
            "Sources/Classifier.mlmodel",
            "mlmodel",
            "coremlc",
        ),
        (
            "scn_repo",
            "Sources/Scene.scnassets/world.scn",
            "scn",
            "scntool",
        ),
        (
            "map_repo",
            "Sources/Migrate.xcmappingmodel/xcmapping.xml",
            "<mapping/>",
            "mapc",
        ),
    ] {
        let repo = make_repo(name, &[(rel, body)]);
        let verdict = preflight_direct_macos_eligibility_with_developer_dir(
            &repo,
            None,
            "Demo",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
            Some(&empty_dev_dir),
            None,
        );
        assert!(
            matches!(verdict, DirectAutoPreflight::Fallback { ref reason } if reason.contains(expect_tool)),
            "expected explicit '{expect_tool}' fallback when DEVELOPER_DIR lacks Xcode tools, got {verdict:?}"
        );
    }
}

#[test]
fn product_types_app_clip_messages_xpc_and_ui_test_info_plist_and_layout_rules() {
    use crate::pbxproj_build::{
        build_resolved_app_info_plist_with_manifest, build_resolved_appex_info_plist_with_manifest,
        build_resolved_xctest_info_plist_with_manifest,
    };

    let make_target = |name: &str, ptype: &str| ResolvedPbxTarget {
        id: format!("T_{name}"),
        name: name.into(),
        product_name: name.into(),
        module_name: name.into(),
        product_type: ptype.into(),
        bundle_id: format!("com.example.{name}"),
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
        build_settings: BTreeMap::new(),
        settings_diagnostics: Vec::new(),
    };

    // 1. App Clip uses app Info.plist (`CFBundlePackageType = "APPL"`, no NSExtension error).
    let clip = make_target(
        "MyClip",
        "com.apple.product-type.application.on-demand-install-capable",
    );
    assert!(clip.is_app_clip());
    let clip_plist = build_resolved_app_info_plist_with_manifest(
        &clip,
        "com.example.app.Clip",
        "1.0",
        "1",
        "17.0",
        "18.0",
        None,
    )
    .expect("App Clip Info.plist must succeed without NSExtension");
    assert_eq!(
        clip_plist
            .get("CFBundlePackageType")
            .and_then(|v| v.as_string()),
        Some("APPL")
    );
    assert_eq!(
        appex_embed_subdir_for_platform(&clip.product_type, ApplePlatform::IosSimulator),
        "AppClips"
    );

    // 2. Messages App uses app Info.plist (`CFBundlePackageType = "APPL"`, no NSExtension error).
    let msg = make_target("MyMessages", "com.apple.product-type.application.messages");
    assert!(msg.is_messages_app());
    let msg_plist = build_resolved_app_info_plist_with_manifest(
        &msg,
        "com.example.app.Messages",
        "1.0",
        "1",
        "17.0",
        "18.0",
        None,
    )
    .expect("Messages App Info.plist must succeed without NSExtension");
    assert_eq!(
        msg_plist
            .get("CFBundlePackageType")
            .and_then(|v| v.as_string()),
        Some("APPL")
    );

    // 3. XPC Service skips NSExtension check, emits XPC!, and embeds under Contents/XPCServices on macOS.
    let xpc = make_target("HelperXPC", "com.apple.product-type.xpc-service");
    assert!(xpc.is_xpc_service());
    let xpc_plist = build_resolved_appex_info_plist_with_manifest(
        &xpc,
        "com.example.app.HelperXPC",
        "1.0",
        "1",
        "14.0",
        "15.0",
        None,
    )
    .expect("XPC Service Info.plist must succeed without NSExtension");
    assert_eq!(
        xpc_plist
            .get("CFBundlePackageType")
            .and_then(|v| v.as_string()),
        Some("XPC!")
    );
    assert_eq!(
        appex_embed_subdir_for_platform(&xpc.product_type, ApplePlatform::MacOs),
        "Contents/XPCServices"
    );
    assert_eq!(
        appex_embed_subdir_for_platform(&xpc.product_type, ApplePlatform::IosSimulator),
        "XPCServices"
    );

    // 4. UI Test bundle uses XCTest BNDL Info.plist without NSExtension.
    let uit = make_target("DemoUITests", "com.apple.product-type.bundle.ui-testing");
    assert!(uit.is_ui_test());
    let uit_plist = build_resolved_xctest_info_plist_with_manifest(
        &uit,
        "com.example.DemoUITests",
        "1.0",
        "1",
        "17.0",
        "18.0",
        None,
    )
    .expect("UI Test bundle Info.plist must succeed without NSExtension");
    assert_eq!(
        uit_plist
            .get("CFBundlePackageType")
            .and_then(|v| v.as_string()),
        Some("BNDL")
    );
}

#[test]
fn c_cas_keys_normalize_generated_sources_under_cache_dir_across_worktrees() {
    let td = tempfile::tempdir().unwrap();
    let tc = synthetic_test_toolchain(td.path(), None);
    let wt1 = td.path().join("wt1");
    let wt2 = td.path().join("wt2");
    let cas1 = td.path().join("cas1");
    let cas2 = td.path().join("cas2");
    let mc = td.path().join("mc");
    fs::create_dir_all(&wt1).unwrap();
    fs::create_dir_all(&wt2).unwrap();
    fs::create_dir_all(cas1.join("momc/abc")).unwrap();
    fs::create_dir_all(cas2.join("momc/def")).unwrap();
    fs::create_dir_all(&mc).unwrap();

    let gen1 = cas1.join("momc/abc/Entity+CoreDataClass.m");
    let gen2 = cas2.join("momc/def/Entity+CoreDataClass.m");
    fs::write(&gen1, "int entity_v1(void) { return 1; }\n").unwrap();
    fs::write(&gen2, "int entity_v1(void) { return 1; }\n").unwrap();

    let tc_dom = [7u8; 32];
    let hdr_fp = [3u8; 32];
    let flags = vec!["-O0".to_string()];

    let k1 = compute_c_file_cache_key_with_cas_roots_and_pods(
        &gen1,
        &wt1,
        None,
        Some(&cas1),
        None,
        &flags,
        &tc_dom,
        &hdr_fp,
        None,
        None,
    )
    .unwrap();
    let k2 = compute_c_file_cache_key_with_cas_roots_and_pods(
        &gen2,
        &wt2,
        None,
        Some(&cas2),
        None,
        &flags,
        &tc_dom,
        &hdr_fp,
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        k1, k2,
        "generated .m files under cache_dir must produce identical cross-worktree Clang CAS keys"
    );

    let sc1 = StatHashCache::load(&cas1);
    let sc2 = StatHashCache::load(&cas2);
    let n1 = DepPathNormalizer::new(&wt1, None, None, &cas1, &tc, &mc);
    let n2 = DepPathNormalizer::new(&wt2, None, None, &cas2, &tc, &mc);
    let pf1 = compute_c_perfile_base_key(
        &gen1,
        &wt1,
        None,
        Some(&n1),
        &flags,
        &[],
        &tc_dom,
        &sc1,
        None,
    )
    .unwrap();
    let pf2 = compute_c_perfile_base_key(
        &gen2,
        &wt2,
        None,
        Some(&n2),
        &flags,
        &[],
        &tc_dom,
        &sc2,
        None,
    )
    .unwrap();
    assert_eq!(
        pf1, pf2,
        "generated .m files under cache_dir must produce identical cross-worktree perfile base keys"
    );
}

#[test]
fn push_canonical_primary_file_inputs_preserves_module_file_order_and_aligns_outputs() {
    let files = ["Model.swift", "ExtA.swift", "ExtB.swift", "Main.swift"];

    // Unsorted / duplicate primary indices must be normalized to canonical ascending order
    // while keeping every non-primary file in its exact module position.
    let mut args = vec!["-frontend".to_string(), "-c".to_string()];
    let ordered =
        swift_compile::push_canonical_primary_file_inputs(&mut args, &files, &[2, 0, 2], |s| s);
    assert_eq!(ordered, vec![0, 2]);
    assert_eq!(
        args,
        vec![
            "-frontend",
            "-c",
            "-primary-file",
            "Model.swift",
            "ExtA.swift",
            "-primary-file",
            "ExtB.swift",
            "Main.swift",
        ]
    );

    // Separate batches for ExtA (index 1) and ExtB (index 2) must present the exact same
    // underlying module file order to swift-frontend so implicit inherited protocol conformance
    // ownership stays single-owner across batches.
    let mut batch_a = Vec::new();
    let ord_a =
        swift_compile::push_canonical_primary_file_inputs(&mut batch_a, &files, &[1], |s| s);
    let mut batch_b = Vec::new();
    let ord_b =
        swift_compile::push_canonical_primary_file_inputs(&mut batch_b, &files, &[2], |s| s);
    assert_eq!(ord_a, vec![1]);
    assert_eq!(ord_b, vec![2]);
    let strip_primary = |v: &[String]| -> Vec<String> {
        v.iter()
            .filter(|a| a.as_str() != "-primary-file")
            .cloned()
            .collect()
    };
    assert_eq!(strip_primary(&batch_a), files);
    assert_eq!(strip_primary(&batch_b), files);
    assert_eq!(
        batch_b,
        vec![
            "Model.swift",
            "ExtA.swift",
            "-primary-file",
            "ExtB.swift",
            "Main.swift"
        ]
    );
}

#[test]
fn dep_path_normalizer_roundtrips_external_cloned_source_packages_and_tracks_env_seen() {
    let td = tempfile::tempdir().unwrap();
    let wt1 = td.path().join("wt1");
    let wt2 = td.path().join("wt2");
    let work1 = td.path().join("dd1/direct-build");
    let work2 = td.path().join("dd2/direct-build");
    let cas = td.path().join("cas");
    let mc = td.path().join("mc");
    let sp1 = td.path().join("external-sp-1");
    let sp2 = td.path().join("external-sp-2");

    let chk1 = sp1.join("checkouts/PkgA/Sources/CFoo/include/foo.h");
    let art1 = sp1.join("artifacts/Vendor.xcframework/ios-arm64-simulator/Vendor.framework/Modules/module.modulemap");
    let chk2 = sp2.join("checkouts/PkgA/Sources/CFoo/include/foo.h");
    let art2 = sp2.join("artifacts/Vendor.xcframework/ios-arm64-simulator/Vendor.framework/Modules/module.modulemap");
    for d in [&wt1, &wt2, &work1, &work2, &cas, &mc] {
        fs::create_dir_all(d).unwrap();
    }
    for p in [&chk1, &art1, &chk2, &art2] {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, "/* stable header */\n").unwrap();
    }

    let tc = synthetic_test_toolchain(td.path(), None);
    let n1 = DepPathNormalizer::new(&wt1, Some(&wt1), Some(&work1), &cas, &tc, &mc)
        .with_source_packages_dirs(std::slice::from_ref(&sp1));
    let n2 = DepPathNormalizer::new(&wt2, Some(&wt2), Some(&work2), &cas, &tc, &mc)
        .with_source_packages_dirs(std::slice::from_ref(&sp2));

    let tok_chk = n1.normalize(&chk1, None).unwrap();
    let tok_art = n1.normalize(&art1, None).unwrap();
    assert_eq!(tok_chk, "@spm-checkouts/PkgA/Sources/CFoo/include/foo.h");
    assert_eq!(
        tok_art,
        "@spm-artifacts/Vendor.xcframework/ios-arm64-simulator/Vendor.framework/Modules/module.modulemap"
    );
    assert_eq!(n1.denormalize(&tok_chk).as_deref(), Some(chk1.as_path()));
    assert_eq!(n1.denormalize(&tok_art).as_deref(), Some(art1.as_path()));
    assert_eq!(n2.denormalize(&tok_chk).as_deref(), Some(chk2.as_path()));
    assert_eq!(n2.denormalize(&tok_art).as_deref(), Some(art2.as_path()));

    // Target-scoped `env-seen` markers must isolate unrelated targets' cold overlap checks.
    let env_a = [0x11u8; 32];
    let env_b = [0x22u8; 32];
    assert!(!perfile_swift_env_seen(&cas, None, &env_a));
    assert!(!perfile_swift_env_seen(&cas, None, &env_b));
    mark_perfile_swift_env_seen(&cas, None, &env_a);
    assert!(perfile_swift_env_seen(&cas, None, &env_a));
    assert!(!perfile_swift_env_seen(&cas, None, &env_b));
}

#[test]
fn swift_state_hit_requires_requested_swiftmodule() {
    let mut st = SwiftIncState::default();
    assert!(swift_state_covers_request(&st, false, false));
    assert!(
        !swift_state_covers_request(&st, false, true),
        "a plain build state must not satisfy a test host build that needs the .swiftmodule"
    );
    st.swiftmodule_rel = Some("swiftmod/App.swiftmodule".into());
    assert!(swift_state_covers_request(&st, false, true));
    assert!(!swift_state_covers_request(&st, true, true));
    st.const_values_rel_paths = vec!["consts/a.swiftconstvalues".into()];
    assert!(swift_state_covers_request(&st, true, true));
}

#[test]
fn unit_test_key_tag_scopes_test_objects_to_the_checkout() {
    let a = unit_test_key_tag(b"tag\0", Path::new("/wt/a"));
    let b = unit_test_key_tag(b"tag\0", Path::new("/wt/b"));
    assert_ne!(a, b);
    assert!(a.starts_with(b"tag\0"));
}

#[test]
fn write_swift_rsp_file_quotes_spaces_and_backslashes() {
    let td = tempfile::tempdir().unwrap();
    let rsp = td.path().join("args.rsp");
    let args = vec![
        "/plain/File.swift".to_string(),
        "/path with spaces/My \"Quoted\"\\File.swift".to_string(),
    ];
    write_swift_rsp_file(&rsp, &args).unwrap();
    let raw = fs::read_to_string(&rsp).unwrap();
    let lines: Vec<&str> = raw.lines().collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0], "/plain/File.swift");
    assert_eq!(
        lines[1],
        "\"/path with spaces/My \\\"Quoted\\\"\\\\File.swift\""
    );
}

#[test]
fn pack_lpt_swift_batches_scales_heavy_byte_targets_up_to_twelve_bins() {
    // 71 files totaling ~4 MiB (mirroring SwiftSyntax's generated AST nodes) should pack into up
    // to 12 balanced byte bins so multi-process LPT parallelizes Sema+SILGen across P-cores.
    let sizes: Vec<(usize, u64)> = (0..71).map(|i| (i, 60_000)).collect();
    let batches = pack_lpt_swift_batches(&sizes);
    assert!(
        (6..=12).contains(&batches.len()),
        "expected 6..=12 balanced bins for 71 heavy files, got {}",
        batches.len()
    );
    let total: usize = batches.iter().map(Vec::len).sum();
    assert_eq!(total, 71);
}

#[test]
fn direct_compiler_warnings_parse_dedup_and_sidecar_roundtrip() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let shadow_cwd = td.path().join("work/swift-inc/.src");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&shadow_cwd).unwrap();

    let raw = format!(
        "{}/Sources/App.swift:12:9: warning: variable 'unused' was never used; consider replacing with '_'\n\
         ../.wt/Sources/Helper.swift:4:5: warning: main actor-isolated property accessed\n\
         {}/Sources/App.swift:12:9: warning: variable 'unused' was never used; consider replacing with '_'\n\
         {}/Sources/App.swift:12:9: note: declared here\n\
         {}/Sources/Broken.swift:99:1: error: cannot find 'nope' in scope\n",
        repo.display(),
        shadow_cwd.display(),
        repo.display(),
        repo.display(),
    );

    let parsed = parse_direct_compiler_warnings(&raw, &repo, Some(&shadow_cwd));
    assert_eq!(
        parsed.len(),
        2,
        "must keep only unique warnings, got: {parsed:?}"
    );
    assert_eq!(parsed[0].severity, "warning");
    assert_eq!(parsed[0].file.as_deref(), Some("Sources/App.swift"));
    assert_eq!(parsed[0].line, Some(12));
    assert_eq!(parsed[0].column, Some(9));
    assert_eq!(parsed[1].file.as_deref(), Some("Sources/Helper.swift"));
    assert!(diagnostic_matches_source_rel(
        &parsed[0],
        "Sources/App.swift"
    ));
    assert!(!diagnostic_matches_source_rel(
        &parsed[0],
        "Sources/Helper.swift"
    ));

    // Sidecar persistence + warm CAS read round-trip.
    let obj = td.path().join("objs/App.o");
    fs::create_dir_all(obj.parent().unwrap()).unwrap();
    fs::write(&obj, b"obj").unwrap();
    write_cached_sidecar_diagnostics(&obj, &parsed);
    assert!(cached_diag_sidecar_path(&obj).is_file());
    let loaded = read_cached_sidecar_diagnostics(&obj);
    assert_eq!(loaded.len(), 2);
    assert_eq!(loaded[0].message, parsed[0].message);

    // CasCounters deduplicates warnings across concurrent / warm tasks.
    let counters = CasCounters::default();
    counters.record_diagnostics(&parsed);
    counters.record_diagnostics(&loaded);
    let taken = counters.take_diagnostics();
    assert_eq!(taken.len(), 2);

    // Multi-file Swift batch: unmatched warnings (e.g. bridging header) attach to ordered_batch[0].
    let rels = vec!["Sources/A.swift".to_string(), "Sources/B.swift".to_string()];
    let mut batch_in = vec![
        xcloom_core::diagnostics::CompilerDiagnostic {
            severity: "warning".into(),
            file: Some("Sources/B.swift".into()),
            line: Some(7),
            column: Some(5),
            message: "unused var in B".into(),
            snippet: None,
        },
        xcloom_core::diagnostics::CompilerDiagnostic {
            severity: "warning".into(),
            file: Some("Sources/Bridging-Header.h".into()),
            line: Some(3),
            column: Some(1),
            message: "deprecated header warning".into(),
            snippet: None,
        },
    ];
    let partitioned =
        swift_batch::assign_swift_batch_warnings_per_file(&[0, 1], &rels, &rels, &batch_in);
    assert_eq!(partitioned.len(), 2);
    assert_eq!(partitioned[1].len(), 1);
    assert_eq!(partitioned[1][0].message, "unused var in B");
    assert_eq!(
        partitioned[0].len(),
        1,
        "unmatched bridging-header warning must attach to ordered_batch[0]"
    );
    assert_eq!(partitioned[0][0].message, "deprecated header warning");
    batch_in.clear();
}

#[test]
fn llvm_lto_mode_and_cas_key_isolation() {
    let mut bs = BTreeMap::new();
    assert_eq!(resolve_llvm_lto_mode(&bs), LlvmLtoMode::Off);
    assert_eq!(resolve_swift_lto_mode(&bs), LlvmLtoMode::Off);
    assert_eq!(resolve_effective_link_lto_mode(&bs), LlvmLtoMode::Off);
    assert_eq!(LlvmLtoMode::Off.swift_flag(), None);
    assert_eq!(LlvmLtoMode::Off.clang_flag(), None);

    // Apple Clang.xcspec vs Swift.xcspec parity: LLVM_LTO enables Clang LTO ONLY,
    // never Swift `-lto=llvm-thin` (which is controlled exclusively by `SWIFT_LTO`).
    bs.insert("LLVM_LTO".into(), "YES_THIN".into());
    assert_eq!(resolve_llvm_lto_mode(&bs), LlvmLtoMode::Thin);
    assert_eq!(resolve_swift_lto_mode(&bs), LlvmLtoMode::Off);
    assert_eq!(resolve_effective_link_lto_mode(&bs), LlvmLtoMode::Thin);
    assert_eq!(LlvmLtoMode::Thin.swift_flag(), Some("-lto=llvm-thin"));
    assert_eq!(LlvmLtoMode::Thin.clang_flag(), Some("-flto=thin"));

    bs.insert("LLVM_LTO".into(), "yes".into());
    assert_eq!(resolve_llvm_lto_mode(&bs), LlvmLtoMode::Full);
    assert_eq!(resolve_swift_lto_mode(&bs), LlvmLtoMode::Off);
    assert_eq!(resolve_effective_link_lto_mode(&bs), LlvmLtoMode::Full);
    assert_eq!(LlvmLtoMode::Full.swift_flag(), Some("-lto=llvm-full"));
    assert_eq!(LlvmLtoMode::Full.clang_flag(), Some("-flto=full"));

    bs.insert("LLVM_LTO".into(), "NO".into());
    assert_eq!(resolve_llvm_lto_mode(&bs), LlvmLtoMode::Off);
    assert_eq!(resolve_effective_link_lto_mode(&bs), LlvmLtoMode::Off);

    // Explicit SWIFT_LTO enables Swift LTO and linker LTO without toggling Clang LLVM_LTO.
    bs.insert("SWIFT_LTO".into(), "YES_THIN".into());
    assert_eq!(resolve_llvm_lto_mode(&bs), LlvmLtoMode::Off);
    assert_eq!(resolve_swift_lto_mode(&bs), LlvmLtoMode::Thin);
    assert_eq!(resolve_effective_link_lto_mode(&bs), LlvmLtoMode::Thin);

    bs.insert("SWIFT_LTO".into(), "YES".into());
    assert_eq!(resolve_swift_lto_mode(&bs), LlvmLtoMode::Full);
    assert_eq!(resolve_effective_link_lto_mode(&bs), LlvmLtoMode::Full);

    // Full LTO on either Clang or Swift dominates Thin at link time.
    bs.insert("LLVM_LTO".into(), "YES_THIN".into());
    assert_eq!(resolve_effective_link_lto_mode(&bs), LlvmLtoMode::Full);

    // Apple Ld.xcspec parity: linker optimization defaults to `-O0` in Debug and `-Os` in Release,
    // enabling ld identical code folding (`<deduplicated_symbol>`) on Release links, while explicit
    // `GCC_OPTIMIZATION_LEVEL=0` on Release resolves to `-O0` (disabling deduplication).
    let mut ld_bs = BTreeMap::new();
    assert_eq!(resolve_linker_opt_flag(&ld_bs, true), "-O0");
    assert_eq!(resolve_linker_opt_flag(&ld_bs, false), "-Os");
    ld_bs.insert("GCC_OPTIMIZATION_LEVEL".into(), "0".into());
    assert_eq!(resolve_linker_opt_flag(&ld_bs, false), "-O0");
    ld_bs.insert("GCC_OPTIMIZATION_LEVEL".into(), "2".into());
    assert_eq!(resolve_linker_opt_flag(&ld_bs, false), "-O2");
    ld_bs.insert("LD_OPTIMIZATION_LEVEL".into(), "z".into());
    assert_eq!(resolve_linker_opt_flag(&ld_bs, false), "-Oz");

    // Verify Swift, Clang, SPM, and Link CAS keys never collide across LTO modes.
    let td = tempfile::tempdir().unwrap();
    let sw_src = td.path().join("Main.swift");
    let c_src = td.path().join("Helper.c");
    fs::write(&sw_src, "public func hi() -> Int { 1 }\n").unwrap();
    fs::write(&c_src, "int helper(void) { return 1; }\n").unwrap();
    let tc = synthetic_test_toolchain(td.path(), None);
    let tc_domain = [0x42u8; 32];
    let stat_cache = StatHashCache::load(td.path());
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: Some(&tc_domain),
        cache_dir: td.path(),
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
    let sw_key = |lto: LlvmLtoMode| {
        compute_swift_target_cache_key_fast(
            &SwiftKeyInputs {
                tag: b"lto-test\0",
                source_root: td.path(),
                flags: &[],
                application_extension_api_only: false,
                objc_header_name: None,
                macro_digests: &[],
                bridging_header: None,
                dep_swiftmodules: &[],
                dep_modulemaps: &[],
                header_dirs: &[],
                swift_files: std::slice::from_ref(&sw_src),
                underlying_module_digest: None,
                dep_frameworks_digest: None,
                xcframework_digests: &[],
                llvm_lto: lto,
            },
            None,
            &ctx,
        )
        .unwrap()
        .0
    };
    let (sw_off, sw_thin, sw_full) = (
        sw_key(LlvmLtoMode::Off),
        sw_key(LlvmLtoMode::Thin),
        sw_key(LlvmLtoMode::Full),
    );
    assert_ne!(sw_off, sw_thin);
    assert_ne!(sw_thin, sw_full);
    assert_ne!(sw_off, sw_full);

    let c_off = compute_c_file_cache_key_with_pods(
        &c_src,
        td.path(),
        &["-Os".into()],
        &tc_domain,
        &[0u8; 32],
        Some(&stat_cache),
        None,
    )
    .unwrap();
    let c_thin = compute_c_file_cache_key_with_pods(
        &c_src,
        td.path(),
        &["-Os".into(), "-flto=thin".into()],
        &tc_domain,
        &[0u8; 32],
        Some(&stat_cache),
        None,
    )
    .unwrap();
    let c_full = compute_c_file_cache_key_with_pods(
        &c_src,
        td.path(),
        &["-Os".into(), "-flto=full".into()],
        &tc_domain,
        &[0u8; 32],
        Some(&stat_cache),
        None,
    )
    .unwrap();
    assert_ne!(c_off, c_thin);
    assert_ne!(c_thin, c_full);

    let spm_spec = crate::spm_graph::ResolvedSpmTarget {
        key: "pkg::Core".into(),
        package_name: "Pkg".into(),
        package_identity: "pkg".into(),
        package_root: td.path().to_path_buf(),
        name: "Core".into(),
        module_name: "Core".into(),
        target_type: crate::spm_graph::SpmTargetType::Regular,
        target_dir: td.path().to_path_buf(),
        sources: Vec::new(),
        public_headers_dir: None,
        header_search_dirs: Vec::new(),
        resources: Vec::new(),
        copy_resources: Vec::new(),
        core_data_models: Vec::new(),
        core_data_mapping_models: Vec::new(),
        dependency_keys: Vec::new(),
        has_unrepresented_host_deps: false,
        swift_flags: Vec::new(),
        c_flags: Vec::new(),
        cxx_flags: Vec::new(),
        linker_frameworks: Vec::new(),
        linker_libraries: Vec::new(),
        swift_language_mode: "5".into(),
        deployment_target: None,
        package_access: true,
        c_language_standard: None,
        cxx_language_standard: None,
        binary_xcframework_path: None,
        system_modulemap_path: None,
        plugin_usages: Vec::new(),
    };
    let spm_key_for = |clang_lto: Option<&str>, swift_lto: Option<&str>| {
        let mut extra = BTreeMap::new();
        if let Some(v) = clang_lto {
            extra.insert("LLVM_LTO".into(), v.into());
        }
        if let Some(v) = swift_lto {
            extra.insert("SWIFT_LTO".into(), v.into());
        }
        let tuning = SpmBuildTuning::from_build_settings(&extra, false, "arm64");
        spm_target::compute_spm_target_cache_key(
            &spm_target::SpmTargetKeyInputs {
                tc_domain: &tc_domain,
                xcode_product_build: "16A242d",
                spec: &spm_spec,
                repo_root: None,
                package_c99: "pkg",
                is_debug: false,
                enable_spm_testing: false,
                enable_spm_hot_ready: false,
                uses_testing_frameworks: false,
                use_single_fe_wmo: false,
                tuning: &tuning,
                swift_xcc_flags: &[],
                target_macros: &[],
                target_xcframeworks: &[],
                dep_arts: &[],
                hdr_dirs: &[],
                sorted_sources: &[],
                plugin_generated_swift: &[],
                has_declared_resources: false,
            },
            None,
            &stat_cache,
            &hdr_cache,
        )
        .unwrap()
        .0
    };
    let (spm_off, spm_thin, spm_full, spm_swift_thin) = (
        spm_key_for(None, None),
        spm_key_for(Some("YES_THIN"), None),
        spm_key_for(Some("YES"), None),
        spm_key_for(None, Some("YES_THIN")),
    );
    assert_ne!(spm_off, spm_thin);
    assert_ne!(spm_thin, spm_full);
    assert_ne!(spm_off, spm_swift_thin);
    assert_ne!(spm_thin, spm_swift_thin);

    let lk_off = compute_link_cache_key_with_precomputed(&LinkKeyInputs {
        tc_domain: &tc_domain,
        triple: "arm64-apple-ios17.0-simulator",
        is_dylib: false,
        is_appex: false,
        is_debug: false,
        install_name: None,
        source_root: td.path(),
        normalized_link_flags: &[],
        ordered_inputs: &[],
        cocoapods_state_digest: None,
    })
    .unwrap();
    let lk_thin = compute_link_cache_key_with_precomputed(&LinkKeyInputs {
        tc_domain: &tc_domain,
        triple: "arm64-apple-ios17.0-simulator",
        is_dylib: false,
        is_appex: false,
        is_debug: false,
        install_name: None,
        source_root: td.path(),
        normalized_link_flags: &["--llvm-lto=thin".into()],
        ordered_inputs: &[],
        cocoapods_state_digest: None,
    })
    .unwrap();
    assert_ne!(lk_off, lk_thin);
}

#[test]
fn strip_style_and_deployment_postprocessing_semantics() {
    let mut target = ResolvedPbxTarget {
        id: "T1".into(),
        name: "Demo".into(),
        product_name: "Demo".into(),
        module_name: "Demo".into(),
        product_type: "com.apple.product-type.application".into(),
        bundle_id: "com.example.demo".into(),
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
        build_settings: BTreeMap::new(),
        settings_diagnostics: Vec::new(),
    };

    // Debug never strips.
    target
        .build_settings
        .insert("STRIP_INSTALLED_PRODUCT".into(), "YES".into());
    target
        .build_settings
        .insert("DEPLOYMENT_POSTPROCESSING".into(), "YES".into());
    assert!(!should_strip_installed_product(&target, true, true));
    assert!(!should_strip_installed_product(&target, true, false));

    // Release non-archive requires both STRIP_INSTALLED_PRODUCT=YES and DEPLOYMENT_POSTPROCESSING=YES.
    assert!(should_strip_installed_product(&target, false, false));
    target
        .build_settings
        .insert("DEPLOYMENT_POSTPROCESSING".into(), "NO".into());
    assert!(!should_strip_installed_product(&target, false, false));
    // Release archive defaults to stripping unless STRIP_INSTALLED_PRODUCT=NO.
    assert!(should_strip_installed_product(&target, false, true));
    target
        .build_settings
        .insert("STRIP_INSTALLED_PRODUCT".into(), "NO".into());
    assert!(!should_strip_installed_product(&target, false, true));
    assert!(!should_strip_installed_product(&target, false, false));

    // STRIP_STYLE + STRIP_SWIFT_SYMBOLS mapping & executable vs dylib safety.
    assert!(should_strip_swift_symbols(&target));
    assert_eq!(resolve_strip_style(&target), StripStyle::All);
    assert_eq!(StripStyle::All.strip_flags(false, false), &[] as &[&str]);
    assert_eq!(
        StripStyle::All.strip_flags(false, true),
        &["-r", "-u", "-T"]
    );
    assert_eq!(StripStyle::All.strip_flags(true, false), &["-S", "-x"]);
    assert_eq!(StripStyle::All.strip_flags(true, true), &["-S", "-x", "-T"]);
    assert_eq!(
        format_strip_tag(true, StripStyle::NonGlobal, true),
        "strip:non-global:T"
    );
    assert_eq!(
        format_strip_tag(true, StripStyle::NonGlobal, false),
        "strip:non-global"
    );
    assert_eq!(format_strip_tag(false, StripStyle::All, true), "nostrip");

    target
        .build_settings
        .insert("STRIP_STYLE".into(), "non-global".into());
    assert_eq!(resolve_strip_style(&target), StripStyle::NonGlobal);
    assert_eq!(
        StripStyle::NonGlobal.strip_flags(false, false),
        &["-S", "-x"]
    );
    assert_eq!(
        StripStyle::NonGlobal.strip_flags(false, true),
        &["-S", "-x", "-T"]
    );
    assert_eq!(
        StripStyle::NonGlobal.strip_flags(true, true),
        &["-S", "-x", "-T"]
    );

    target
        .build_settings
        .insert("STRIP_STYLE".into(), "debugging".into());
    assert_eq!(resolve_strip_style(&target), StripStyle::Debugging);
    assert_eq!(StripStyle::Debugging.strip_flags(false, false), &["-S"]);
    assert_eq!(
        StripStyle::Debugging.strip_flags(false, true),
        &["-S", "-T"]
    );
    assert_eq!(StripStyle::Debugging.strip_flags(true, true), &["-S", "-T"]);

    target
        .build_settings
        .insert("STRIP_SWIFT_SYMBOLS".into(), "NO".into());
    assert!(!should_strip_swift_symbols(&target));
}

#[test]
fn actool_counters_deduplicate_same_key_across_precompile_and_bundle_phases() {
    use std::sync::atomic::Ordering;
    let counters = CasCounters::default();
    // Phase 2 precompile misses CAS and compiles catalog key `cat-A`, then Phase 5 bundle
    // assembly re-reads the same key from CAS: must record 1 compiled, 0 cached, 1 miss, 0 hits.
    counters.record_actool("cat-A", false);
    counters.record_actool("cat-A", true);
    assert_eq!(counters.compiled_actool.load(Ordering::Relaxed), 1);
    assert_eq!(counters.cached_actool.load(Ordering::Relaxed), 0);
    assert_eq!(counters.misses.load(Ordering::Relaxed), 1);
    assert_eq!(counters.hits.load(Ordering::Relaxed), 0);

    // Distinct catalog `cat-B` hitting pre-existing CAS counts once even if read twice.
    counters.record_actool("cat-B", true);
    counters.record_actool("cat-B", true);
    assert_eq!(counters.compiled_actool.load(Ordering::Relaxed), 1);
    assert_eq!(counters.cached_actool.load(Ordering::Relaxed), 1);
    assert_eq!(counters.misses.load(Ordering::Relaxed), 1);
    assert_eq!(counters.hits.load(Ordering::Relaxed), 1);
}

#[test]
fn app_info_plist_ls_requires_iphoneos_follows_xcode_27_generated_plists() {
    let mut target = ResolvedPbxTarget {
        id: "APP".into(),
        name: "Demo".into(),
        product_name: "Demo".into(),
        module_name: "Demo".into(),
        product_type: "com.apple.product-type.application".into(),
        bundle_id: "com.example.demo".into(),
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
        build_settings: BTreeMap::new(),
        settings_diagnostics: Vec::new(),
    };
    let plist_plain = crate::build_resolved_app_info_plist_with_manifest(
        &target,
        "com.example.demo",
        "1.0",
        "1",
        "17.0",
        "18.2",
        None,
    )
    .unwrap();
    // A generated Info.plist (GENERATE_INFOPLIST_FILE = YES) for an iOS app has it: Xcode 27
    // (27B52) writes `LSRequiresIPhoneOS = true` with no source Info.plist and no
    // INFOPLIST_KEY_LSRequiresIPhoneOS (tests/differential engine check, Kitchen fixture).
    assert_eq!(
        plist_plain
            .get("LSRequiresIPhoneOS")
            .and_then(|v| v.as_boolean()),
        Some(true),
        "{plist_plain:?}"
    );

    // `GENERATE_INFOPLIST_FILE = NO` ignores stale `INFOPLIST_KEY_*` build settings.
    let mut from_source = target.clone();
    from_source.generate_infoplist = false;
    from_source.build_settings.insert(
        "INFOPLIST_KEY_CFBundleDisplayName".into(),
        "ShouldNotApply".into(),
    );
    let plist_source = crate::build_resolved_app_info_plist_with_manifest(
        &from_source,
        "com.example.demo",
        "1.0",
        "1",
        "17.0",
        "18.2",
        None,
    )
    .unwrap();
    assert!(
        !plist_source.contains_key("LSRequiresIPhoneOS"),
        "must not add LSRequiresIPhoneOS to a source Info.plist: {plist_source:?}"
    );
    assert!(
        !plist_source.contains_key("CFBundleDisplayName"),
        "GENERATE_INFOPLIST_FILE = NO must ignore INFOPLIST_KEY_* settings: {plist_source:?}"
    );

    // `INFOPLIST_KEY_UISupportedInterfaceOrientations_iPad` / `_iPhone` map to `~ipad` / `~iphone`,
    // and multiplatform `TARGETED_DEVICE_FAMILY = 1,2,4` filters to `[1, 2]` on iOS.
    let mut ios_orient = target.clone();
    ios_orient.build_settings.insert(
        "INFOPLIST_KEY_UISupportedInterfaceOrientations_iPad".into(),
        "UIInterfaceOrientationPortrait UIInterfaceOrientationLandscapeLeft".into(),
    );
    ios_orient.build_settings.insert(
        "INFOPLIST_KEY_UISupportedInterfaceOrientations_iPhone".into(),
        "UIInterfaceOrientationPortrait".into(),
    );
    ios_orient
        .build_settings
        .insert("TARGETED_DEVICE_FAMILY".into(), "1,2,4".into());
    let plist_ios_orient = crate::build_resolved_app_info_plist_with_manifest(
        &ios_orient,
        "com.example.demo",
        "1.0",
        "1",
        "17.0",
        "18.2",
        None,
    )
    .unwrap();
    assert!(
        !plist_ios_orient.contains_key("UISupportedInterfaceOrientations_iPad")
            && !plist_ios_orient.contains_key("UISupportedInterfaceOrientations_iPhone"),
        "must not write raw _iPad/_iPhone keys: {plist_ios_orient:?}"
    );
    assert_eq!(
        plist_ios_orient
            .get("UISupportedInterfaceOrientations~ipad")
            .and_then(|v| v.as_array())
            .map(|a| a.len()),
        Some(2)
    );
    assert_eq!(
        plist_ios_orient
            .get("UISupportedInterfaceOrientations~iphone")
            .and_then(|v| v.as_array())
            .map(|a| a.len()),
        Some(1)
    );
    assert_eq!(
        plist_ios_orient
            .get("UIDeviceFamily")
            .and_then(|v| v.as_array())
            .map(|a| a
                .iter()
                .filter_map(|v| v.as_unsigned_integer())
                .collect::<Vec<_>>()),
        Some(vec![1, 2]),
        "iOS UIDeviceFamily must filter out watchOS family 4: {plist_ios_orient:?}"
    );

    // Generated xctest Info.plist must NOT receive `LSRequiresIPhoneOS`.
    let mut xctest_target = target.clone();
    xctest_target.product_type = "com.apple.product-type.bundle.unit-test".into();
    let plist_xctest = crate::pbxproj_build::build_resolved_xctest_info_plist_with_manifest(
        &xctest_target,
        "com.example.demoTests",
        "1.0",
        "1",
        "17.0",
        "18.2",
        None,
    )
    .unwrap();
    assert!(
        !plist_xctest.contains_key("LSRequiresIPhoneOS"),
        "xctest bundle must not receive LSRequiresIPhoneOS: {plist_xctest:?}"
    );

    // Explicitly declared via INFOPLIST_KEY_LSRequiresIPhoneOS=YES must still be preserved.
    target
        .build_settings
        .insert("INFOPLIST_KEY_LSRequiresIPhoneOS".into(), "YES".into());
    let plist_opt_in = crate::build_resolved_app_info_plist_with_manifest(
        &target,
        "com.example.demo",
        "1.0",
        "1",
        "17.0",
        "18.2",
        None,
    )
    .unwrap();
    assert_eq!(
        plist_opt_in
            .get("LSRequiresIPhoneOS")
            .and_then(|v| v.as_boolean()),
        Some(true)
    );

    // WatchOS generated Info.plist (`GENERATE_INFOPLIST_FILE = YES`, single-target watchOS app)
    // injects target-derived `WKApplication = true` (overriding target `NO` unless
    // `__SKIP_INJECT_INFOPLIST_KEY_WKApplication = YES`), injects `MinimumOSVersion~ipad = "9.0"`,
    // and filters multiplatform `TARGETED_DEVICE_FAMILY` to `[4]`.
    let watch_manifest: xcloom_core::toolchain::SdkManifest =
        serde_json::from_value(serde_json::json!({
            "platform": "watchsimulator",
            "canonical_name": "watchsimulator11.0",
            "sdk_version": "11.0",
            "default_deployment_target": "10.0",
            "build_version_platform_id": 9,
        }))
        .unwrap();
    let mut watch_target = target.clone();
    watch_target
        .build_settings
        .remove("INFOPLIST_KEY_LSRequiresIPhoneOS");
    watch_target
        .build_settings
        .insert("TARGETED_DEVICE_FAMILY".into(), "1,2,4".into());
    let watch_plist = crate::build_resolved_app_info_plist_with_manifest(
        &watch_target,
        "com.example.demo.watchkitapp",
        "1.0",
        "1",
        "10.0",
        "11.0",
        Some(&watch_manifest),
    )
    .unwrap();
    assert_eq!(
        watch_plist
            .get("WKApplication")
            .and_then(|v| v.as_boolean()),
        Some(true),
        "generated watchOS app Info.plist must include WKApplication = true: {watch_plist:?}"
    );
    assert_eq!(
        watch_plist
            .get("MinimumOSVersion~ipad")
            .and_then(|v| v.as_string()),
        Some("9.0"),
        "generated watchOS app Info.plist must include MinimumOSVersion~ipad = 9.0: {watch_plist:?}"
    );
    assert_eq!(
        watch_plist
            .get("UIDeviceFamily")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_unsigned_integer()).collect::<Vec<_>>()),
        Some(vec![4]),
        "watchOS UIDeviceFamily must filter multiplatform TARGETED_DEVICE_FAMILY to [4]: {watch_plist:?}"
    );

    // Target-derived override beats `INFOPLIST_KEY_WKApplication = NO` unless `__SKIP_INJECT_*` is set.
    let mut watch_target_no = watch_target.clone();
    watch_target_no
        .build_settings
        .insert("INFOPLIST_KEY_WKApplication".into(), "NO".into());
    let watch_override_plist = crate::build_resolved_app_info_plist_with_manifest(
        &watch_target_no,
        "com.example.demo.watchkitapp",
        "1.0",
        "1",
        "10.0",
        "11.0",
        Some(&watch_manifest),
    )
    .unwrap();
    assert_eq!(
        watch_override_plist
            .get("WKApplication")
            .and_then(|v| v.as_boolean()),
        Some(true)
    );

    watch_target_no.build_settings.insert(
        "__SKIP_INJECT_INFOPLIST_KEY_WKApplication".into(),
        "YES".into(),
    );
    let watch_skip_plist = crate::build_resolved_app_info_plist_with_manifest(
        &watch_target_no,
        "com.example.demo.watchkitapp",
        "1.0",
        "1",
        "10.0",
        "11.0",
        Some(&watch_manifest),
    )
    .unwrap();
    assert_eq!(
        watch_skip_plist
            .get("WKApplication")
            .and_then(|v| v.as_boolean()),
        Some(false)
    );

    // Legacy WatchKit 2 app (`com.apple.product-type.application.watchapp2`) injects `WKWatchKitApp`,
    // not `WKApplication`.
    let mut watch_legacy = watch_target.clone();
    watch_legacy.product_type = "com.apple.product-type.application.watchapp2".into();
    let watch_legacy_plist = crate::build_resolved_app_info_plist_with_manifest(
        &watch_legacy,
        "com.example.demo.watchkitapp",
        "1.0",
        "1",
        "10.0",
        "11.0",
        Some(&watch_manifest),
    )
    .unwrap();
    assert!(!watch_legacy_plist.contains_key("WKApplication"));
    assert_eq!(
        watch_legacy_plist
            .get("WKWatchKitApp")
            .and_then(|v| v.as_boolean()),
        Some(true)
    );

    let mut watch_source = watch_target.clone();
    watch_source.generate_infoplist = false;
    let watch_source_plist = crate::build_resolved_app_info_plist_with_manifest(
        &watch_source,
        "com.example.demo.watchkitapp",
        "1.0",
        "1",
        "10.0",
        "11.0",
        Some(&watch_manifest),
    )
    .unwrap();
    assert!(!watch_source_plist.contains_key("WKApplication"));
    assert!(!watch_source_plist.contains_key("MinimumOSVersion~ipad"));

    let mut watch_appex = watch_target.clone();
    watch_appex.product_type = "com.apple.product-type.app-extension".into();
    let watch_appex_plist = crate::build_resolved_app_info_plist_with_manifest(
        &watch_appex,
        "com.example.demo.watchkitapp.widget",
        "1.0",
        "1",
        "10.0",
        "11.0",
        Some(&watch_manifest),
    )
    .unwrap();
    assert!(!watch_appex_plist.contains_key("WKApplication"));
    assert!(!watch_appex_plist.contains_key("MinimumOSVersion~ipad"));
}

#[test]
fn info_plist_preserves_infoplist_key_whitespace_and_elides_xcode_27_empty_keys() {
    let td = tempfile::tempdir().unwrap();
    let src_plist = td.path().join("Info.plist");
    fs::write(
        &src_plist,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleExecutable</key><string>$(EXECUTABLE_NAME)</string>
  <key>CFBundleIdentifier</key><string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
  <key>CFBundleName</key><string>$(PRODUCT_NAME)</string>
  <key>CFBundleGetInfoString</key><string></string>
  <key>NSHumanReadableCopyright</key><string></string>
  <key>NSPrincipalClass</key><string></string>
  <key>CustomEmptyKey</key><string></string>
  <key>CFBundleDocumentTypes</key>
  <array>
    <dict>
      <key>CFBundleTypeName</key><string>Note</string>
      <key>CFBundleTypeIconFile</key><string></string>
      <key>CFBundleTypeRole</key><string>Editor</string>
    </dict>
  </array>
</dict></plist>"#,
    )
    .unwrap();

    let mut target = ResolvedPbxTarget {
        id: "T_FSNOTES".into(),
        name: "FSNotesApp".into(),
        product_name: "FSNotesApp".into(),
        module_name: "FSNotesApp".into(),
        product_type: "com.apple.product-type.application".into(),
        bundle_id: "com.example.fsnotes".into(),
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        deployment_target: "16.0".into(),
        infoplist_file: Some(src_plist),
        generate_infoplist: true,
        ..Default::default()
    };
    target.build_settings.insert(
        "INFOPLIST_KEY_NSPhotoLibraryAddUsageDescription".into(),
        "Save posters and Anime Sharing Cards into Photos. ".into(),
    );
    target.build_settings.insert(
        "INFOPLIST_KEY_ITSAppUsesNonExemptEncryption".into(),
        " NO ".into(),
    );
    target.build_settings.insert(
        "INFOPLIST_KEY_NSCameraUsageDescription".into(),
        String::new(),
    );
    target.build_settings.insert(
        "INFOPLIST_KEY_NSHumanReadableCopyright".into(),
        String::new(),
    );

    let plist = crate::build_resolved_app_info_plist_with_manifest(
        &target,
        "com.example.fsnotes",
        "1.0",
        "1",
        "16.0",
        "27.2",
        None,
    )
    .unwrap();

    // Exact trailing whitespace from INFOPLIST_KEY_* survives verbatim, and explicitly empty
    // non-elided INFOPLIST_KEY_* values (like Mlem's `INFOPLIST_KEY_NSPhotoLibraryAddUsageDescription = ""`)
    // are emitted as `""` while elided keys (`NSHumanReadableCopyright`) are dropped.
    assert_eq!(
        plist
            .get("NSPhotoLibraryAddUsageDescription")
            .and_then(|v| v.as_string()),
        Some("Save posters and Anime Sharing Cards into Photos. ")
    );
    assert_eq!(
        plist
            .get("NSCameraUsageDescription")
            .and_then(|v| v.as_string()),
        Some("")
    );
    assert_eq!(
        plist
            .get("ITSAppUsesNonExemptEncryption")
            .and_then(|v| v.as_boolean()),
        Some(false)
    );
    // Xcode 27.2 empty-key elision drops empty CFBundleGetInfoString, NSHumanReadableCopyright,
    // NSPrincipalClass, and nested CFBundleTypeIconFile, while keeping non-empty and non-listed keys.
    assert!(!plist.contains_key("CFBundleGetInfoString"));
    assert!(!plist.contains_key("NSHumanReadableCopyright"));
    assert!(!plist.contains_key("NSPrincipalClass"));
    assert_eq!(
        plist.get("CustomEmptyKey").and_then(|v| v.as_string()),
        Some(""),
        "non-listed empty string key must not be elided"
    );
    let doc_types = plist
        .get("CFBundleDocumentTypes")
        .and_then(|v| v.as_array())
        .unwrap();
    let doc0 = doc_types[0].as_dictionary().unwrap();
    assert!(
        !doc0.contains_key("CFBundleTypeIconFile"),
        "nested empty CFBundleTypeIconFile must be elided recursively"
    );
    assert_eq!(
        doc0.get("CFBundleTypeRole").and_then(|v| v.as_string()),
        Some("Editor"),
        "non-empty CFBundleTypeRole must be preserved"
    );
    assert_eq!(
        crate::pbxproj_build::INFOPLIST_ELIDE_IF_EMPTY_KEYS.len(),
        24,
        "Xcode 27.2 elision table has exactly 24 keys"
    );
}

#[test]
fn asset_optimization_icon_resolution_and_bundle_resource_presence_checks() {
    let mut bs = BTreeMap::new();
    assert_eq!(resolve_asset_catalog_optimization(&bs), None);
    bs.insert("ASSETCATALOG_COMPILER_OPTIMIZATION".into(), "space".into());
    assert_eq!(resolve_asset_catalog_optimization(&bs), Some("space"));
    bs.insert("ASSETCATALOG_COMPILER_OPTIMIZATION".into(), "TIME".into());
    assert_eq!(resolve_asset_catalog_optimization(&bs), Some("time"));
    bs.insert(
        "ASSETCATALOG_COMPILER_OPTIMIZATION".into(),
        "unknown".into(),
    );
    assert_eq!(resolve_asset_catalog_optimization(&bs), None);

    let td = tempfile::tempdir().unwrap();
    let cat = td.path().join("Assets.xcassets");
    let icon = td.path().join("AppIcon.icon");
    fs::create_dir_all(&cat).unwrap();
    fs::create_dir_all(&icon).unwrap();
    fs::write(cat.join("Contents.json"), r#"{"info":{"version":1}}"#).unwrap();
    fs::write(icon.join("icon.json"), r#"{"groups":[]}"#).unwrap();

    let fams = vec!["iphone".to_string()];
    let k_none = compute_actool_cache_key_with_symbols(
        std::slice::from_ref(&cat),
        td.path(),
        None,
        None,
        None,
        ApplePlatform::IosSimulator,
        "17.0",
        "16A242d",
        &fams,
        "en",
        false,
        false,
        None,
    )
    .unwrap();
    let k_space = compute_actool_cache_key_with_symbols(
        std::slice::from_ref(&cat),
        td.path(),
        None,
        None,
        None,
        ApplePlatform::IosSimulator,
        "17.0",
        "16A242d",
        &fams,
        "en",
        false,
        false,
        Some("space"),
    )
    .unwrap();
    let k_time = compute_actool_cache_key_with_symbols(
        std::slice::from_ref(&cat),
        td.path(),
        None,
        None,
        None,
        ApplePlatform::IosSimulator,
        "17.0",
        "16A242d",
        &fams,
        "en",
        false,
        false,
        Some("time"),
    )
    .unwrap();
    assert_ne!(k_none, k_space);
    assert_ne!(k_space, k_time);

    // Check `resolve_target_app_icon_name` and `bundle_resource_outputs_present`.
    let src_lproj = td.path().join("Resources/en.lproj");
    fs::create_dir_all(&src_lproj).unwrap();
    let src_strings = src_lproj.join("Localizable.strings");
    fs::write(&src_strings, "\"hello\" = \"Hello v1\";\n").unwrap();

    let target = ResolvedPbxTarget {
        id: "T1".into(),
        name: "Demo".into(),
        product_name: "Demo".into(),
        module_name: "Demo".into(),
        product_type: "com.apple.product-type.application".into(),
        bundle_id: "com.example.demo".into(),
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
        resources: vec![
            crate::pbxproj_build::PbxResourceItem::XcAssets(cat.clone()),
            crate::pbxproj_build::PbxResourceItem::LocalizedFile {
                lang: "en".into(),
                path: src_strings.clone(),
            },
        ],
        interface_builder_files: Vec::new(),
        metal_sources: Vec::new(),
        icon_bundles: vec![icon.clone()],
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
        build_settings: BTreeMap::new(),
        settings_diagnostics: Vec::new(),
    };
    let catalogs = target_asset_catalogs(&target);
    assert!(catalogs.contains(&icon));
    assert_eq!(
        resolve_target_app_icon_name(&target, &catalogs).as_deref(),
        Some("AppIcon")
    );

    let bundle_dir = td.path().join("Demo.app");
    fs::create_dir_all(bundle_dir.join("en.lproj")).unwrap();
    // Missing Localizable.strings and Assets.car must be detected.
    assert!(!bundle_resource_outputs_present(&target, &bundle_dir, true));
    fs::write(bundle_dir.join("Assets.car"), b"BOMStore").unwrap();
    assert!(!bundle_resource_outputs_present(&target, &bundle_dir, true));
    fs::write(
        bundle_dir.join("en.lproj/Localizable.strings"),
        "\"hello\" = \"Hello v1\";\n",
    )
    .unwrap();
    assert!(bundle_resource_outputs_present(&target, &bundle_dir, true));
    // Removing Assets.car must immediately force re-population.
    fs::remove_file(bundle_dir.join("Assets.car")).unwrap();
    assert!(!bundle_resource_outputs_present(&target, &bundle_dir, true));
}

#[test]
fn simulator_embedded_entitlements_uses_faketeamid_when_team_unset_and_reads_target_attributes_and_xcodegen(
) {
    let td = tempfile::tempdir().unwrap();
    let ent_path = td.path().join("Sample.entitlements");
    fs::write(
        &ent_path,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>keychain-access-groups</key>
	<array>
		<string>$(AppIdentifierPrefix)com.example.shared</string>
		<string>$(TeamIdentifierPrefix)com.example.team</string>
	</array>
</dict>
</plist>"#,
    )
    .unwrap();

    // 1. When DEVELOPMENT_TEAM and effective_team are unset, simulator entitlements fall back to
    //    Apple Xcode's `FAKETEAMID` prefix instead of emitting a bare bundle identifier.
    let mut build_settings = BTreeMap::new();
    build_settings.insert(
        "PRODUCT_BUNDLE_IDENTIFIER".into(),
        "com.example.demo".into(),
    );
    let target = ResolvedPbxTarget {
        id: "T_NO_TEAM".into(),
        name: "Demo".into(),
        module_name: "Demo".into(),
        product_name: "Demo".into(),
        product_type: "com.apple.product-type.application".into(),
        bundle_id: "com.example.demo".into(),
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        deployment_target: "18.0".into(),
        explicit_deployment_target: None,
        infoplist_file: None,
        info_plist_properties: plist::Dictionary::new(),
        generate_infoplist: true,
        code_sign_entitlements: Some(ent_path),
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
    };
    let sim_ent = resolve_simulator_embedded_entitlements(
        &target,
        "",
        "com.example.demo",
        ApplePlatform::IosSimulator,
    )
    .unwrap()
    .expect("simulator entitlements must be produced");
    let parsed: plist::Dictionary = plist::from_bytes(&sim_ent.xml_bytes).unwrap();
    assert_eq!(
        parsed
            .get("application-identifier")
            .and_then(|v| v.as_string()),
        Some("FAKETEAMID.com.example.demo")
    );
    let groups: Vec<&str> = parsed
        .get("keychain-access-groups")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .filter_map(|v| v.as_string())
        .collect();
    assert_eq!(
        groups,
        vec!["FAKETEAMID.com.example.shared", "com.example.team"]
    );

    // 1b. Even when a login Keychain fallback team is supplied via `effective_team`,
    //     `$(TeamIdentifierPrefix)` stays empty unless `DEVELOPMENT_TEAM` is explicitly set.
    let sim_kc = resolve_simulator_embedded_entitlements(
        &target,
        "TEAM123456",
        "com.example.demo",
        ApplePlatform::IosSimulator,
    )
    .unwrap()
    .expect("simulator entitlements with keychain fallback team");
    let kc_parsed: plist::Dictionary = plist::from_bytes(&sim_kc.xml_bytes).unwrap();
    assert_eq!(
        kc_parsed
            .get("application-identifier")
            .and_then(|v| v.as_string()),
        Some("TEAM123456.com.example.demo")
    );
    let kc_groups: Vec<&str> = kc_parsed
        .get("keychain-access-groups")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .filter_map(|v| v.as_string())
        .collect();
    assert_eq!(
        kc_groups,
        vec!["TEAM123456.com.example.shared", "com.example.team"]
    );

    // 1c. When `DEVELOPMENT_TEAM` IS explicitly configured on the target, `$(TeamIdentifierPrefix)`
    //     expands to `<DEVELOPMENT_TEAM>.`.
    let mut explicit_team_target = target.clone();
    explicit_team_target
        .build_settings
        .insert("DEVELOPMENT_TEAM".into(), "ABCD123456".into());
    let sim_explicit = resolve_simulator_embedded_entitlements(
        &explicit_team_target,
        "ABCD123456",
        "com.example.demo",
        ApplePlatform::IosSimulator,
    )
    .unwrap()
    .expect("simulator entitlements with explicit DEVELOPMENT_TEAM");
    let exp_parsed: plist::Dictionary = plist::from_bytes(&sim_explicit.xml_bytes).unwrap();
    let exp_groups: Vec<&str> = exp_parsed
        .get("keychain-access-groups")
        .and_then(|v| v.as_array())
        .unwrap()
        .iter()
        .filter_map(|v| v.as_string())
        .collect();
    assert_eq!(
        exp_groups,
        vec![
            "ABCD123456.com.example.shared",
            "ABCD123456.com.example.team"
        ]
    );

    // 2. An omitted team may use the device target attribute. Xcode ignores that
    //    attribute when evaluating simulator entitlements.
    let proj_dir = td.path().join("AttrTeam.xcodeproj");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(
        td.path().join("App.swift"),
        "@main struct App { static func main() {} }\n",
    )
    .unwrap();
    fs::write(
        proj_dir.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
  archiveVersion = 1; classes = {}; objectVersion = 56;
  objects = {
    1000 = { isa = PBXBuildFile; fileRef = 1001; };
    1001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; };
    1002 = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = AttrTeam.app; sourceTree = BUILT_PRODUCTS_DIR; };
    1003 = { isa = PBXGroup; children = (1001, 1002); sourceTree = "<group>"; };
    1004 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (1000); runOnlyForDeploymentPostprocessing = 0; };
    1005 = { isa = PBXNativeTarget; buildConfigurationList = 1006; buildPhases = (1004); buildRules = (); dependencies = (); name = AttrTeam; productName = AttrTeam; productReference = 1002; productType = "com.apple.product-type.application"; };
    1006 = { isa = XCConfigurationList; buildConfigurations = (1007); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
    1007 = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_BUNDLE_IDENTIFIER = com.example.attr; PRODUCT_NAME = AttrTeam; SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 18.0; }; name = Debug; };
    1008 = { isa = XCConfigurationList; buildConfigurations = (1009); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
    1009 = { isa = XCBuildConfiguration; buildSettings = { SDKROOT = iphoneos; }; name = Debug; };
    1010 = { isa = PBXProject; attributes = { TargetAttributes = { 1005 = { DevelopmentTeam = ATTR987654; }; }; }; buildConfigurationList = 1008; compatibilityVersion = "Xcode 14.0"; mainGroup = 1003; productRefGroup = 1003; projectDirPath = ""; projectRoot = ""; targets = (1005); };
  };
  rootObject = 1010;
}"#,
    )
    .unwrap();
    for (platform, expected) in [
        (ApplePlatform::Ios, Some("ATTR987654")),
        (ApplePlatform::IosSimulator, None),
    ] {
        let parsed_pbx = crate::pbxproj_build::PbxProject::parse_xcodeproj_for_platform(
            &proj_dir,
            "Debug",
            platform,
            Some("26.0"),
        )
        .unwrap();
        let pbx_target = parsed_pbx.select_application_target(None).unwrap();
        assert_eq!(
            pbx_target
                .build_settings
                .get("DEVELOPMENT_TEAM")
                .map(String::as_str)
                .filter(|s| !s.is_empty()),
            expected,
            "{platform:?}"
        );
    }

    // 3. XcodeGen `options.developmentTeam` populates DEVELOPMENT_TEAM for both app and widget.
    let yml_dir = td.path().join("yml_app");
    fs::create_dir_all(yml_dir.join("Sources")).unwrap();
    fs::write(
        yml_dir.join("Sources/App.swift"),
        "@main struct App { static func main() {} }\n",
    )
    .unwrap();
    let yml_path = yml_dir.join("project.yml");
    fs::write(
        &yml_path,
        r#"name: YmlDemo
options:
  bundleIdPrefix: com.example
  developmentTeam: YMLTEAM123
targets:
  YmlDemo:
    type: application
    platform: iOS
    sources: [Sources]
  YmlDemoWidgets:
    type: app-extension
    platform: iOS
    sources: [Sources]
"#,
    )
    .unwrap();
    let parsed_yml =
        crate::xcodegen::parse_xcodegen_file(&yml_path, "Debug", Some("26.0")).unwrap();
    for t in &parsed_yml.targets {
        assert_eq!(
            t.build_settings.get("DEVELOPMENT_TEAM").map(String::as_str),
            Some("YMLTEAM123"),
            "target {} must inherit options.developmentTeam",
            t.name
        );
    }
}

#[test]
fn preflight_unknown_scheme_returns_invalid_input_with_available_schemes_and_keeps_valid_spm_fallback(
) {
    let td = tempfile::tempdir().unwrap();
    let proj_dir = td.path().join("Demo.xcodeproj");
    fs::create_dir_all(proj_dir.join("xcshareddata/xcschemes")).unwrap();
    fs::create_dir_all(td.path().join("Pkg/Sources/SharedKit")).unwrap();
    fs::write(
        td.path().join("Pkg/Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription
let package = Package(name: "SharedPkg", products: [.library(name: "SharedKit", targets: ["SharedKit"])], targets: [.target(name: "SharedKit")])
"#,
    )
    .unwrap();
    fs::write(
        td.path().join("Pkg/Sources/SharedKit/Lib.swift"),
        "public let x = 1\n",
    )
    .unwrap();
    fs::write(
        td.path().join("App.swift"),
        "@main struct App { static func main() {} }\n",
    )
    .unwrap();
    fs::write(
        proj_dir.join("xcshareddata/xcschemes/DemoScheme.xcscheme"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7"><BuildAction><BuildActionEntries>
<BuildActionEntry buildForRunning="YES"><BuildableReference BlueprintName="DemoApp" BuildableName="DemoApp.app" ReferencedContainer="container:Demo.xcodeproj"/></BuildActionEntry>
</BuildActionEntries></BuildAction></Scheme>"#,
    )
    .unwrap();
    fs::write(
        proj_dir.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
  archiveVersion = 1; classes = {}; objectVersion = 56;
  objects = {
    1000 = { isa = PBXBuildFile; fileRef = 1001; };
    1001 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = App.swift; sourceTree = "<group>"; };
    1002 = { isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = DemoApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
    1003 = { isa = PBXGroup; children = (1001, 1002); sourceTree = "<group>"; };
    1004 = { isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (1000); runOnlyForDeploymentPostprocessing = 0; };
    1005 = { isa = PBXNativeTarget; buildConfigurationList = 1006; buildPhases = (1004); buildRules = (); dependencies = (); name = DemoApp; productName = DemoApp; productReference = 1002; productType = "com.apple.product-type.application"; };
    1006 = { isa = XCConfigurationList; buildConfigurations = (1007); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
    1007 = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_BUNDLE_IDENTIFIER = com.example.demo; PRODUCT_NAME = DemoApp; SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 18.0; }; name = Debug; };
    1008 = { isa = XCConfigurationList; buildConfigurations = (1009); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
    1009 = { isa = XCBuildConfiguration; buildSettings = { SDKROOT = iphoneos; }; name = Debug; };
    1011 = { isa = XCLocalSwiftPackageReference; relativePath = Pkg; };
    1010 = { isa = PBXProject; buildConfigurationList = 1008; compatibilityVersion = "Xcode 14.0"; mainGroup = 1003; packageReferences = (1011); productRefGroup = 1003; projectDirPath = ""; projectRoot = ""; targets = (1005); };
  };
  rootObject = 1010;
}"#,
    )
    .unwrap();

    // Nonexistent scheme must fail fast with InvalidInput listing available schemes & targets.
    let bad = preflight_direct_macos_eligibility(
        td.path(),
        None,
        "NoSuchScheme",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    match bad {
        DirectAutoPreflight::InvalidInput { kind, ref reason } => {
            assert_eq!(kind, DirectInvalidInputKind::UnknownScheme);
            assert!(reason.contains("NoSuchScheme"), "reason: {reason}");
            assert!(reason.contains("DemoScheme"), "reason: {reason}");
            assert!(reason.contains("DemoApp"), "reason: {reason}");
            // The CLI reads the list back for `error.available_schemes`: schemes only, no targets.
            let err = DirectInvalidInputError::new(kind, reason.clone());
            assert_eq!(err.available_schemes(), vec!["DemoScheme".to_string()]);
        }
        other => panic!("expected InvalidInput for nonexistent scheme, got {other:?}"),
    }

    // Misspelled or wrong-case configuration must fail fast with UnknownConfiguration listing
    // declared build configurations instead of silently falling back to Debug.
    for bad_cfg in ["Relase", "debug"] {
        let cfg_res = preflight_direct_macos_eligibility(
            td.path(),
            None,
            "DemoApp",
            ApplePlatform::IosSimulator,
            bad_cfg,
            "build",
            false,
            false,
            false,
            &[],
        );
        match cfg_res {
            DirectAutoPreflight::InvalidInput { kind, ref reason } => {
                assert_eq!(kind, DirectInvalidInputKind::UnknownConfiguration);
                assert!(reason.contains(bad_cfg), "reason: {reason}");
                assert!(reason.contains("Debug"), "reason: {reason}");
            }
            other => {
                panic!("expected UnknownConfiguration InvalidInput for '{bad_cfg}', got {other:?}")
            }
        }
        let val_err =
            validate_local_build_configuration(td.path(), None, bad_cfg, false, Some(&proj_dir))
                .expect_err("validate_local_build_configuration must reject unknown configuration");
        assert_eq!(val_err.kind, DirectInvalidInputKind::UnknownConfiguration);
        assert_eq!(val_err.code(), "usage_error");
        assert!(val_err.message.contains("Debug"));
    }
    assert!(
        validate_local_build_configuration(td.path(), None, "Debug", false, Some(&proj_dir),)
            .is_ok()
    );

    // Valid local SwiftPM product scheme must NOT trigger InvalidInput (stays Fallback).
    let spm = preflight_direct_macos_eligibility(
        td.path(),
        None,
        "SharedKit",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    );
    assert!(
        matches!(spm, DirectAutoPreflight::Fallback { .. }),
        "local SwiftPM scheme must remain Fallback, got {spm:?}"
    );
}

#[test]
fn simulator_keychain_team_selection_matches_xcode_rules_and_falls_back_on_ambiguity() {
    use xcloom_asc::{IdentityChannel, KeychainDiscoveryReport, KeychainIdentitySummary};

    let make_id =
        |team: &str, channel: IdentityChannel, expired: bool, trusted: bool, has_key: bool| {
            KeychainIdentitySummary {
                team_id: team.to_string(),
                common_name: format!("Apple Development: Dev ({team})"),
                sha1_fingerprint: "0".repeat(40),
                sha256_fingerprint: "0".repeat(64),
                serial_hex: "01".to_string(),
                not_after_unix: 2_000_000_000,
                expired,
                channel,
                has_private_key: has_key,
                trusted_by_macos: trusted,
                matching_local_profile_count: 0,
                imported_in_xcloom: false,
            }
        };

    // 1. Empty report -> None (caller falls back to FAKETEAMID)
    assert_eq!(
        select_simulator_keychain_team_from_report(&KeychainDiscoveryReport::default()),
        None
    );

    // 2. Single valid trusted unexpired Development identity + Distribution cert on another team
    //    -> returns the unambiguous Development team ID.
    let mut rep = KeychainDiscoveryReport::default();
    rep.identities_by_team.insert(
        "DEVTEAM001".into(),
        vec![
            make_id(
                "DEVTEAM001",
                IdentityChannel::Development,
                false,
                true,
                true,
            ),
            make_id("DEVTEAM001", IdentityChannel::Development, true, true, true),
        ],
    );
    rep.identities_by_team.insert(
        "DISTTEAM02".into(),
        vec![make_id(
            "DISTTEAM02",
            IdentityChannel::Distribution,
            false,
            true,
            true,
        )],
    );
    rep.identities_by_team.insert(
        "UNTRUSTED3".into(),
        vec![
            make_id(
                "UNTRUSTED3",
                IdentityChannel::Development,
                false,
                false,
                true,
            ),
            make_id(
                "UNTRUSTED3",
                IdentityChannel::Development,
                false,
                true,
                false,
            ),
        ],
    );
    assert_eq!(
        select_simulator_keychain_team_from_report(&rep).as_deref(),
        Some("DEVTEAM001")
    );

    // 3. Multiple distinct valid Development teams -> None (ambiguous, falls back to FAKETEAMID).
    rep.identities_by_team.insert(
        "DEVTEAM002".into(),
        vec![make_id(
            "DEVTEAM002",
            IdentityChannel::Development,
            false,
            true,
            true,
        )],
    );
    assert_eq!(select_simulator_keychain_team_from_report(&rep), None);
}

#[test]
fn xcodegen_rejects_unknown_configuration_and_accepts_declared_and_default_configs() {
    let td = tempfile::tempdir().unwrap();
    fs::create_dir_all(td.path().join("Sources")).unwrap();
    fs::write(
        td.path().join("Sources/App.swift"),
        "@main struct App { static func main() {} }\n",
    )
    .unwrap();
    // Without top-level `configs:`, XcodeGen defaults to Debug + Release.
    fs::write(
        td.path().join("project.yml"),
        "name: Demo\ntargets:\n  Demo:\n    type: application\n    platform: iOS\n    sources: [Sources]\n    settings:\n      base:\n        PRODUCT_BUNDLE_IDENTIFIER: com.example.demo\n",
    )
    .unwrap();

    for ok_cfg in ["Debug", "Release"] {
        assert!(
            validate_local_build_configuration(td.path(), None, ok_cfg, false, None).is_ok(),
            "expected default XcodeGen config '{ok_cfg}' to pass"
        );
    }
    let bad = validate_local_build_configuration(td.path(), None, "Relase", false, None)
        .expect_err("misspelled Relase must fail");
    assert_eq!(bad.kind, DirectInvalidInputKind::UnknownConfiguration);
    assert!(bad.message.contains("Relase"));
    assert!(bad.message.contains("Debug, Release"));
}

#[test]
fn test_preflight_rejects_unknown_scheme_even_when_unit_test_targets_exist() {
    let td = tempfile::tempdir().unwrap();
    fs::create_dir_all(td.path().join("Tests")).unwrap();
    fs::write(td.path().join("Tests/DemoTests.swift"), "import XCTest\n").unwrap();
    fs::write(
        td.path().join("project.yml"),
        "name: Demo\ntargets:\n  DemoTests:\n    type: bundle.unit-test\n    platform: iOS\n    sources: [Tests]\n    settings:\n      base:\n        PRODUCT_BUNDLE_IDENTIFIER: com.example.demotests\n",
    )
    .unwrap();
    let res = preflight_direct_macos_test_eligibility(
        td.path(),
        None,
        "NoSuchScheme",
        ApplePlatform::IosSimulator,
        &[],
        true,
        None,
    );
    match res {
        DirectAutoPreflight::InvalidInput { kind, ref reason } => {
            assert_eq!(kind, DirectInvalidInputKind::UnknownScheme);
            assert!(reason.contains("NoSuchScheme"), "reason: {reason}");
            assert!(reason.contains("DemoTests"), "reason: {reason}");
            // No shared scheme: the targets are the `--scheme` values to offer.
            let err = DirectInvalidInputError::new(kind, reason.clone());
            assert_eq!(err.available_schemes(), vec!["DemoTests".to_string()]);
            let other_kind =
                DirectInvalidInputError::new(DirectInvalidInputKind::UnknownConfiguration, reason);
            assert!(other_kind.available_schemes().is_empty());
        }
        other => panic!("expected UnknownScheme InvalidInput, got {other:?}"),
    }
}

#[test]
fn adhoc_signing_identity_digest_invalidates_legacy_adhoc_cas_salt() {
    let empty_profiles = BTreeMap::new();
    let current =
        signing::signing_identity_digest(&SigningMaterial::AdHoc, "TEAM012345", &empty_profiles);
    let legacy =
        xcloom_asc::compute_signing_identity_digest("TEAM012345", "adhoc", &empty_profiles);
    assert_ne!(
        current, legacy,
        "ad-hoc signing digest must bust stale pre-signed CAS entries from legacy 'adhoc' salt"
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn direct_macos_ios_simulator_adhoc_omits_team_id_and_keeps_entitlements_oracle() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("SimTeamApp");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(
        repo.join("Sources/App.swift"),
        "@main struct SimTeamMain { static func main() {} }\n",
    )
    .unwrap();
    fs::write(
        repo.join("Sources/SimTeamApp.entitlements"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.application-groups</key>
    <array>
        <string>$(AppIdentifierPrefix)group.com.example.simteam</string>
    </array>
</dict>
</plist>
"#,
    )
    .unwrap();
    fs::write(
        repo.join("project.yml"),
        r#"name: SimTeamApp
targets:
  SimTeamApp:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Sources]
    entitlements:
      path: Sources/SimTeamApp.entitlements
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.example.simteam
        DEVELOPMENT_TEAM: TEAM012345
"#,
    )
    .unwrap();

    let work_dir = td.path().join("work");
    let cache_dir = td.path().join("cache");
    let mut opts = MacosDirectBuildOptions::new(&repo, &work_dir, &cache_dir);
    opts.scheme_or_target = Some("SimTeamApp".into());
    opts.platform = ApplePlatform::IosSimulator;
    opts.configuration = "Debug".into();

    let res = build_macos_direct(&opts).expect("iOS simulator direct build must succeed");
    assert!(res.app_path.is_dir());

    // 1. Pure verifier reports valid ad-hoc signature with empty CodeDirectory TeamIdentifier
    //    and DER entitlements slot (0xfade7172) for empty simulator entitlements.
    let pure = xcloom_sign::verify_signature_pure(&res.app_path).unwrap();
    assert!(pure.valid, "pure verify failed: {pure:?}");
    assert!(pure.adhoc);
    assert!(
        pure.has_entitlements && pure.has_der_entitlements,
        "ad-hoc simulator app must emit XML + DER entitlements slots (0xfade7171/0xfade7172): {pure:?}"
    );
    assert!(
        pure.team_id.is_empty(),
        "ad-hoc simulator CodeDirectory must omit TeamIdentifier, got {:?}",
        pure.team_id
    );

    // 2. Real Apple `codesign -dv` reports `flags=0x2(adhoc)` + `TeamIdentifier=not set`, and
    //    `codesign --verify --deep --strict` passes.
    let dv = std::process::Command::new("/usr/bin/codesign")
        .args(["-dv"])
        .arg(&res.app_path)
        .output()
        .expect("spawn codesign -dv");
    assert!(dv.status.success(), "codesign -dv failed: {:?}", dv);
    let dv_text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&dv.stdout),
        String::from_utf8_lossy(&dv.stderr)
    );
    assert!(
        dv_text.contains("flags=0x2(adhoc)"),
        "expected adhoc flag in codesign -dv:\n{dv_text}"
    );
    assert!(
        dv_text.contains("TeamIdentifier=not set"),
        "expected TeamIdentifier=not set in codesign -dv:\n{dv_text}"
    );
    assert!(
        !dv_text.contains("TeamIdentifier=TEAM012345"),
        "CS_ADHOC CodeDirectory must never carry TeamIdentifier:\n{dv_text}"
    );

    let verify = std::process::Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(&res.app_path)
        .output()
        .expect("spawn codesign --verify");
    assert!(
        verify.status.success(),
        "codesign --verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );

    // 3. Embedded Mach-O `__TEXT,__entitlements` still retains `<TEAM>.<bundle_id>` & App Group.
    let exec_bytes = fs::read(res.app_path.join("SimTeamApp")).unwrap();
    for needle in [
        b"TEAM012345.com.example.simteam".as_slice(),
        b"TEAM012345.group.com.example.simteam".as_slice(),
    ] {
        assert!(
            exec_bytes.windows(needle.len()).any(|w| w == needle),
            "expected {:?} in __TEXT,__entitlements of simulator binary",
            String::from_utf8_lossy(needle)
        );
    }
}

#[test]
fn wmo_output_file_map_emits_module_level_const_values_entry() {
    let inputs = vec![
        (
            "Sources/A.swift".into(),
            "Sources/A.swift".into(),
            ".src/Sources/A.swift".into(),
        ),
        (
            "Sources/B.swift".into(),
            "Sources/B.swift".into(),
            ".src/Sources/B.swift".into(),
        ),
    ];
    let (ofm_ai, objs_ai, consts_ai) =
        swift_compile::build_wmo_output_file_map("DemoApp", &inputs, false, true);
    assert_eq!(objs_ai.len(), 2);
    assert_eq!(consts_ai, vec!["consts/DemoApp-primary.swiftconstvalues"]);
    assert_eq!(
        ofm_ai
            .get("")
            .and_then(|v| v.get("const-values"))
            .and_then(|v| v.as_str()),
        Some("../consts/DemoApp-primary.swiftconstvalues"),
        "WMO output-file-map must place const-values on the module-level \"\" entry"
    );
    for (_, clean_in, _) in &inputs {
        let per_file = ofm_ai.get(clean_in).expect("per-file WMO entry");
        assert!(per_file.get("object").is_some());
        assert!(
            per_file.get("const-values").is_none(),
            "WMO per-file entries must not carry ignored const-values paths"
        );
    }

    let (ofm_plain, _, consts_plain) =
        swift_compile::build_wmo_output_file_map("DemoApp", &inputs, true, false);
    assert!(consts_plain.is_empty());
    assert!(ofm_plain.get("").is_none());
    assert!(ofm_plain["Sources/A.swift"].get("llvm-bc").is_some());
}

#[test]
fn extract_appintents_metadata_fails_loudly_when_const_values_missing() {
    let td = tempfile::tempdir().unwrap();
    let fake_proc = td.path().join("appintentsmetadataprocessor");
    fs::write(&fake_proc, b"").unwrap();
    let mut tc = synthetic_test_toolchain(td.path(), None);
    tc.appintents_processor_bin = Some(fake_proc);
    let stat_cache = StatHashCache::in_memory();
    let hdr_dir_cache = std::sync::Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let cache_dir = td.path().join("cas");
    let mc_dir = td.path().join("mc");
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cache_dir,
        global_cache_dir: None,
        shared_module_cache: &mc_dir,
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
    let missing = td.path().join("consts/Demo-primary.swiftconstvalues");
    let bin = td.path().join("Demo");
    fs::write(&bin, b"stub").unwrap();
    let err = appintents::extract_appintents_metadata_cached(
        &appintents::AppIntentsExtractSpec {
            target_name: "Demo",
            module_name: "Demo",
            bundle_id: Some("com.example.demo"),
            info_plist_path: None,
            is_debug: false,
            min_os: "18.0",
            triple: "arm64-apple-ios18.0-simulator",
            source_root: td.path(),
            compile_cwd: td.path(),
            swift_sources: &[],
            const_values_files: &[missing],
            static_metadata_files: &[],
            binary_file: &bin,
            dest_resources_dir: td.path(),
        },
        &ctx,
    )
    .expect_err(
        "missing .swiftconstvalues must fail loudly instead of silently returning Ok(None)",
    );
    assert!(
        err.to_string()
            .contains("missing expected AppIntents .swiftconstvalues"),
        "unexpected error: {err}"
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn direct_ios_release_wmo_and_debug_appintents_emit_metadata_and_nlu_oracle() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("IntentOracleApp");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(
        repo.join("Sources/AppMain.swift"),
        "@main struct IntentOracleMain { static func main() {} }\n",
    )
    .unwrap();
    fs::write(
        repo.join("Sources/QuickIntent.swift"),
        r#"import AppIntents

struct PingOracleIntent: AppIntent {
    static var title: LocalizedStringResource = "Ping Oracle"
    func perform() async throws -> some IntentResult {
        .result()
    }
}

struct OracleShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: PingOracleIntent(),
            phrases: ["Ping in \(.applicationName)"],
            shortTitle: "Ping",
            systemImageName: "bolt"
        )
    }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("project.yml"),
        r#"name: IntentOracleApp
targets:
  IntentOracleApp:
    type: application
    platform: iOS
    deploymentTarget: "18.0"
    sources: [Sources]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.example.intentoracle
        INFOPLIST_KEY_CFBundleDisplayName: IntentOracle
"#,
    )
    .unwrap();

    let cache_dir = td.path().join("cache");
    for (cfg, expect_root_yaml) in [("Release", false), ("Debug", true)] {
        let work_dir = td.path().join(format!("work-{cfg}"));
        let mut opts = MacosDirectBuildOptions::new(&repo, &work_dir, &cache_dir);
        opts.scheme_or_target = Some("IntentOracleApp".into());
        opts.platform = ApplePlatform::IosSimulator;
        opts.configuration = cfg.into();

        let res = build_macos_direct(&opts)
            .unwrap_or_else(|e| panic!("direct {cfg} AppIntents build failed: {e:#}"));
        let meta_dir = res.app_path.join("Metadata.appintents");
        let actions_path = meta_dir.join("extract.actionsdata");
        assert!(
            actions_path.is_file(),
            "{cfg} build missing Metadata.appintents/extract.actionsdata"
        );
        assert!(
            meta_dir.join("version.json").is_file(),
            "{cfg} build missing Metadata.appintents/version.json"
        );
        assert!(
            meta_dir.join("nlu/nlu.lzfse").is_file(),
            "{cfg} build missing Metadata.appintents/nlu/nlu.lzfse (appintentsnltrainingprocessor)"
        );
        assert_eq!(
            meta_dir.join("root.ssu.yaml").is_file(),
            expect_root_yaml,
            "{cfg} build root.ssu.yaml presence mismatch"
        );
        let actions_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&actions_path).unwrap()).unwrap();
        assert!(
            actions_val["actions"]["PingOracleIntent"].is_object(),
            "{cfg} extract.actionsdata missing PingOracleIntent action: {actions_val}"
        );
        assert_eq!(
            actions_val["autoShortcuts"]
                .as_array()
                .map(Vec::len)
                .unwrap_or(0),
            1,
            "{cfg} extract.actionsdata missing OracleShortcuts autoShortcut: {actions_val}"
        );
        assert!(
            actions_val["autoShortcutProviderMangledName"]
                .as_str()
                .is_some_and(|s| !s.is_empty()),
            "{cfg} extract.actionsdata missing autoShortcutProviderMangledName: {actions_val}"
        );
        let verify = std::process::Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict"])
            .arg(&res.app_path)
            .output()
            .expect("spawn codesign --verify");
        assert!(
            verify.status.success(),
            "{cfg} codesign --verify failed after AppIntents/NLU generation: {}",
            String::from_utf8_lossy(&verify.stderr)
        );
    }
}

#[test]
fn preflight_direct_test_detects_ui_testing_targets_and_respects_filters() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("MixedTestsRepo");
    fs::create_dir_all(repo.join("App")).unwrap();
    fs::create_dir_all(repo.join("UnitTests")).unwrap();
    fs::create_dir_all(repo.join("IntentTests")).unwrap();
    fs::write(repo.join("App/App.swift"), "import Foundation\n").unwrap();
    fs::write(repo.join("UnitTests/DemoTests.swift"), "import XCTest\n").unwrap();
    fs::write(
        repo.join("IntentTests/DemoIntentTests.swift"),
        "import Testing\n",
    )
    .unwrap();
    fs::write(
        repo.join("project.yml"),
        r#"name: MixedTestsRepo
targets:
  DemoApp:
    type: application
    platform: iOS
    deploymentTarget: "26.0"
    sources: [App]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.demoapp
  DemoTests:
    type: bundle.unit-test
    platform: iOS
    deploymentTarget: "26.0"
    sources: [UnitTests]
    dependencies:
      - target: DemoApp
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.demoapp.tests
  DemoIntentTests:
    type: bundle.ui-testing
    platform: iOS
    deploymentTarget: "26.0"
    sources: [IntentTests]
    dependencies:
      - target: DemoApp
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.demoapp.intenttests
        TEST_TARGET_NAME: DemoApp
"#,
    )
    .unwrap();

    // 1. Unfiltered scheme targeting the app includes DemoIntentTests -> fallback to xcodebuild.
    let unfiltered = preflight_direct_macos_test_eligibility_with_filters(
        &repo,
        None,
        "DemoApp",
        ApplePlatform::IosSimulator,
        &[],
        true,
        None,
        &[],
    );
    assert!(
        matches!(
            &unfiltered,
            DirectAutoPreflight::Fallback { reason }
                if reason.contains("bundle.ui-testing") && reason.contains("DemoIntentTests")
        ),
        "unfiltered mixed scheme must fall back for UI-testing bundle: {unfiltered:?}"
    );

    // 2. Filtering explicitly to DemoIntentTests falls back to xcodebuild.
    let ui_only = preflight_direct_macos_test_eligibility_with_filters(
        &repo,
        None,
        "DemoApp",
        ApplePlatform::IosSimulator,
        &[],
        true,
        None,
        &["DemoIntentTests".to_string()],
    );
    assert!(
        matches!(
            &ui_only,
            DirectAutoPreflight::Fallback { reason }
                if reason.contains("bundle.ui-testing") && reason.contains("DemoIntentTests")
        ),
        "UI-test filter must fall back to xcodebuild: {ui_only:?}"
    );

    // 3. Filtering to both unit + UI-testing targets falls back to xcodebuild so neither is skipped.
    let both = preflight_direct_macos_test_eligibility_with_filters(
        &repo,
        None,
        "DemoApp",
        ApplePlatform::IosSimulator,
        &[],
        true,
        None,
        &["DemoTests".to_string(), "DemoIntentTests".to_string()],
    );
    assert!(
        matches!(
            &both,
            DirectAutoPreflight::Fallback { reason } if reason.contains("DemoIntentTests")
        ),
        "mixed filter must fall back to xcodebuild: {both:?}"
    );

    // 4. Filtering exclusively to the unit-test target stays eligible for Direct Engine.
    let unit_only = preflight_direct_macos_test_eligibility_with_filters(
        &repo,
        None,
        "DemoApp",
        ApplePlatform::IosSimulator,
        &[],
        true,
        None,
        &["DemoTests/MathTests/testSum".to_string()],
    );
    assert_eq!(
        unit_only,
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeGen,
        }
    );

    // 5. UI-testing-only project falls back with explicit bundle.ui-testing reason.
    let ui_repo = td.path().join("UiOnlyRepo");
    fs::create_dir_all(ui_repo.join("App")).unwrap();
    fs::create_dir_all(ui_repo.join("UITests")).unwrap();
    fs::write(ui_repo.join("App/App.swift"), "import Foundation\n").unwrap();
    fs::write(ui_repo.join("UITests/UiTests.swift"), "import XCTest\n").unwrap();
    fs::write(
        ui_repo.join("project.yml"),
        r#"name: UiOnlyRepo
targets:
  DemoApp:
    type: application
    platform: iOS
    deploymentTarget: "26.0"
    sources: [App]
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.uionly
  DemoUITests:
    type: bundle.ui-testing
    platform: iOS
    deploymentTarget: "26.0"
    sources: [UITests]
    dependencies:
      - target: DemoApp
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: io.xcloom.uionly.uitests
        TEST_TARGET_NAME: DemoApp
"#,
    )
    .unwrap();
    let ui_project = preflight_direct_macos_test_eligibility(
        &ui_repo,
        None,
        "DemoApp",
        ApplePlatform::IosSimulator,
        &[],
        true,
        None,
    );
    assert!(
        matches!(
            &ui_project,
            DirectAutoPreflight::Fallback { reason }
                if reason.contains("bundle.ui-testing") && reason.contains("DemoUITests")
        ),
        "UI-only project must report bundle.ui-testing fallback reason: {ui_project:?}"
    );
}

#[test]
fn needs_swift_backdeploy_rpath_gates_by_swift_concurrency_availability() {
    // OS releases that ship Swift Concurrency in the dyld shared cache -> omit `/usr/lib/swift`.
    for modern in [
        "arm64-apple-ios15.0",
        "arm64-apple-ios17.0-simulator",
        "x86_64-apple-ios15.0-simulator",
        "arm64-apple-ios15.0-macabi",
        "arm64-apple-macos12.0",
        "arm64-apple-macosx14.0",
        "arm64_32-apple-watchos8.0",
        "arm64-apple-watchos10.0-simulator",
        "arm64-apple-tvos15.0",
        "arm64-apple-tvos17.0-simulator",
        "arm64-apple-xros1.0",
        "arm64-apple-xros2.0-simulator",
    ] {
        assert!(
            !link::needs_swift_backdeploy_rpath(modern, None),
            "target `{modern}` has Swift Concurrency in the OS and must NOT emit `/usr/lib/swift`"
        );
    }

    // Targets older than the Swift Concurrency OS releases need back-deployed
    // `libswift_Concurrency.dylib` (Swift 5 ABI-stable OSes included, e.g. iOS 12.2 - 14.x).
    for legacy in [
        "arm64-apple-ios14.8",
        "arm64-apple-ios13.0-simulator",
        "arm64-apple-ios12.2",
        "x86_64-apple-ios11.0-simulator",
        "arm64-apple-ios14.0-macabi",
        "x86_64-apple-macos11.7",
        "x86_64-apple-macos10.14.4",
        "x86_64-apple-macosx10.13",
        "arm64_32-apple-watchos7.6",
        "armv7k-apple-watchos5.2",
        "arm64-apple-tvos14.7",
        "arm64-apple-tvos12.2",
    ] {
        assert!(
            link::needs_swift_backdeploy_rpath(legacy, None),
            "target `{legacy}` predates OS Swift Concurrency and MUST emit `/usr/lib/swift`"
        );
    }

    // The SDK's `SwiftConcurrencyMinimumDeploymentTarget` overrides the built-in cutoff ...
    assert!(link::needs_swift_backdeploy_rpath(
        "arm64-apple-ios15.0-simulator",
        Some("16.0")
    ));
    assert!(!link::needs_swift_backdeploy_rpath(
        "arm64-apple-ios14.0-simulator",
        Some("13.0")
    ));
    assert!(!link::needs_swift_backdeploy_rpath(
        "arm64-apple-ios15.0-simulator",
        Some("15.0")
    ));
    // ... an unparsable value falls back to the built-in cutoff ...
    assert!(link::needs_swift_backdeploy_rpath(
        "arm64-apple-ios14.0",
        Some("")
    ));
    // ... and a Mac Catalyst triple (iOS version) ignores the macOS-scale SDK value.
    assert!(link::needs_swift_backdeploy_rpath(
        "arm64-apple-ios14.0-macabi",
        Some("12.0")
    ));
    assert!(!link::needs_swift_backdeploy_rpath(
        "arm64-apple-ios15.0-macabi",
        Some("12.0")
    ));
    // Malformed triples never add the rpath.
    assert!(!link::needs_swift_backdeploy_rpath("arm64-apple", None));
    assert!(!link::needs_swift_backdeploy_rpath("arm64-apple-ios", None));
}

#[test]
fn fastpath_fp_key_includes_intra_module_iface_digest_and_uses_appintents() {
    use std::collections::BTreeSet;
    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("src");
    let cas = td.path().join("cas");
    let mc = td.path().join("mc");
    fs::create_dir_all(&src).unwrap();
    fs::create_dir_all(&cas).unwrap();
    fs::create_dir_all(&mc).unwrap();

    let hdr = src.join("Bridge.h");
    let obj = td.path().join("A.o");
    let const_f = td.path().join("A.swiftconstvalues");
    let dep_d = td.path().join("A.d");
    fs::write(&hdr, "int bridge(void);\n").unwrap();
    fs::write(&obj, b"MACH-O-OBJ").unwrap();
    fs::write(&const_f, b"[]").unwrap();
    fs::write(&dep_d, format!("A.o: {}\n", hdr.display())).unwrap();

    let tc = synthetic_test_toolchain(td.path(), None);
    let normalizer = DepPathNormalizer::new(&src, Some(&src), None, &cas, &tc, &mc);
    let stat_cache = StatHashCache::in_memory();

    let make_env = |iface_byte: u8, uses_appintents: bool| SwiftPerFileEnv {
        target_env_key: [0x11; 32],
        intra_module_iface_digest: [iface_byte; 32],
        parsed_abi: None,
        supplement_digest: None,
        enable_testing: false,
        uses_appintents,
        normalizer: &normalizer,
        own_swift_files: BTreeSet::new(),
        tracked_swiftmodule_dirs: BTreeSet::new(),
        cache_dir: &cas,
        global_cache_dir: None,
        stat_cache: &stat_cache,
        memo: SwiftPerFileMemo::default(),
    };

    let env_a = make_env(0xAA, false);
    let env_b = make_env(0xBB, false);
    let env_ai = make_env(0xAA, true);

    let (k_a, _, _) = record_swift_fastpath_artifact(
        &env_a,
        "Sources/A.swift",
        "deadbeef",
        &obj,
        None,
        &dep_d,
        Some(&src),
        false,
        PublishMeta::default(),
    )
    .unwrap()
    .expect("fp- artifact recorded");
    let (k_b, _, _) = record_swift_fastpath_artifact(
        &env_b,
        "Sources/A.swift",
        "deadbeef",
        &obj,
        None,
        &dep_d,
        Some(&src),
        false,
        PublishMeta::default(),
    )
    .unwrap()
    .expect("fp- artifact recorded");
    let (k_ai, _, _) = record_swift_fastpath_artifact(
        &env_ai,
        "Sources/A.swift",
        "deadbeef",
        &obj,
        Some(&const_f),
        &dep_d,
        Some(&src),
        false,
        PublishMeta::default(),
    )
    .unwrap()
    .expect("fp- artifact recorded with appintents");

    assert!(k_a.starts_with("fp-"));
    assert_ne!(
        k_a, k_b,
        "different intra_module_iface_digest must produce distinct fp- keys"
    );
    assert_ne!(
        k_a, k_ai,
        "uses_appintents=true vs false must produce distinct fp- keys"
    );
}

#[test]
fn script_memo_replay_rejects_escaping_and_absolute_paths() {
    use sha2::{Digest, Sha256};
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("bundle");
    let blobs = td.path().join("blobs");
    let outside = td.path().join("outside-victim.txt");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&blobs).unwrap();
    fs::write(&outside, b"keep-me").unwrap();

    let payload = b"generated-content";
    let sha = hex::encode(Sha256::digest(payload));
    fs::write(blobs.join(&sha), payload).unwrap();
    let stat_cache = StatHashCache::in_memory();

    // 1. Escaping delete `../outside-victim.txt` MUST be rejected and leave file untouched.
    let bad_del: ScriptMemoRootDelta = serde_json::from_value(serde_json::json!({
        "deletes": ["../outside-victim.txt"],
        "writes": []
    }))
    .unwrap();
    assert!(replay_script_memo_root_delta(
        &root,
        &bad_del,
        std::slice::from_ref(&blobs),
        &stat_cache
    )
    .is_none());
    assert_eq!(fs::read(&outside).unwrap(), b"keep-me");

    // 2. Absolute write path MUST be rejected.
    let bad_abs: ScriptMemoRootDelta = serde_json::from_value(serde_json::json!({
        "deletes": [],
        "writes": [{ "rel": outside.display().to_string(), "blob_sha256": sha, "mode": 420 }]
    }))
    .unwrap();
    assert!(replay_script_memo_root_delta(
        &root,
        &bad_abs,
        std::slice::from_ref(&blobs),
        &stat_cache
    )
    .is_none());
    assert_eq!(fs::read(&outside).unwrap(), b"keep-me");

    // 3. Relative traversal write `sub/../../outside-victim.txt` MUST be rejected.
    let bad_trav: ScriptMemoRootDelta = serde_json::from_value(serde_json::json!({
        "deletes": [],
        "writes": [{ "rel": "sub/../../outside-victim.txt", "blob_sha256": sha, "mode": 420 }]
    }))
    .unwrap();
    assert!(replay_script_memo_root_delta(
        &root,
        &bad_trav,
        std::slice::from_ref(&blobs),
        &stat_cache
    )
    .is_none());
    assert_eq!(fs::read(&outside).unwrap(), b"keep-me");

    // 4. Legitimate confined relative write succeeds.
    let good: ScriptMemoRootDelta = serde_json::from_value(serde_json::json!({
        "deletes": [],
        "writes": [{ "rel": "Resources/gen.txt", "blob_sha256": sha, "mode": 420 }]
    }))
    .unwrap();
    assert_eq!(
        replay_script_memo_root_delta(&root, &good, std::slice::from_ref(&blobs), &stat_cache),
        Some(true)
    );
    assert_eq!(fs::read(root.join("Resources/gen.txt")).unwrap(), payload);
}

#[test]
fn prune_stale_embedded_bundles_removes_vanished_bundles_and_preserves_active() {
    let td = tempfile::tempdir().unwrap();
    let app_dir = td.path().join("Demo.app");
    let old_fw = app_dir.join("Frameworks/Old.framework");
    let keep_fw = app_dir.join("Frameworks/Keep.framework");
    let old_ext = app_dir.join("PlugIns/OldWidget.appex");
    let old_spm = app_dir.join("OldPkg_Resources.bundle");
    for d in [&old_fw, &keep_fw, &old_ext, &old_spm] {
        fs::create_dir_all(d).unwrap();
        fs::write(d.join("marker"), b"x").unwrap();
    }

    let mut prev = BTreeMap::new();
    prev.insert("Frameworks/Old.framework".into(), "d1".into());
    prev.insert("Frameworks/Keep.framework".into(), "d2".into());
    prev.insert("PlugIns/OldWidget.appex".into(), "d3".into());
    prev.insert("OldPkg_Resources.bundle".into(), "d4".into());

    let mut next = BTreeMap::new();
    next.insert("Frameworks/Keep.framework".into(), "d2".into());

    assert!(app_bundle::prune_stale_embedded_bundles(
        &app_dir, &app_dir, &prev, &next
    ));
    assert!(!old_fw.exists(), "vanished framework must be removed");
    assert!(!old_ext.exists(), "vanished appex must be removed");
    assert!(!old_spm.exists(), "vanished SPM bundle must be removed");
    assert!(keep_fw.is_dir(), "active framework must remain");
}

#[test]
fn actool_cache_key_distinguishes_rust_car_and_actool_backends() {
    let td = tempfile::tempdir().unwrap();
    let cat = td.path().join("Assets.xcassets");
    fs::create_dir_all(&cat).unwrap();
    fs::write(cat.join("Contents.json"), r#"{"info":{"version":1}}"#).unwrap();

    let fams = vec!["iphone".to_string()];
    let k_rust = compute_actool_cache_key_with_backend_and_stat_cache(
        std::slice::from_ref(&cat),
        td.path(),
        None,
        None,
        Some("WidgetBG"),
        ApplePlatform::IosSimulator,
        "17.0",
        "16A242d",
        &fams,
        "en",
        false,
        false,
        None,
        "rust-car",
        None,
    )
    .unwrap();
    let k_actool = compute_actool_cache_key_with_backend_and_stat_cache(
        std::slice::from_ref(&cat),
        td.path(),
        None,
        None,
        Some("WidgetBG"),
        ApplePlatform::IosSimulator,
        "17.0",
        "16A242d",
        &fams,
        "en",
        false,
        false,
        None,
        "actool",
        None,
    )
    .unwrap();
    assert_ne!(
        k_rust, k_actool,
        "rust-car and actool backends must produce distinct cache keys"
    );
}

#[test]
fn apply_extra_build_settings_expands_inherited_without_clobbering_existing_flags() {
    let td = tempfile::tempdir().unwrap();
    let mut base_settings = BTreeMap::new();
    base_settings.insert(
        "OTHER_SWIFT_FLAGS".into(),
        "-DEXISTING_FLAG -DCOCOAPODS".into(),
    );
    base_settings.insert("OTHER_LDFLAGS".into(), "-ObjC -framework PodKit".into());
    base_settings.insert("SWIFT_VERSION".into(), "5.0".into());

    let mut proj = PbxProject {
        source_root: td.path().to_path_buf(),
        pbxproj_path: td.path().join("Demo.xcodeproj/project.pbxproj"),
        local_spm_packages: Vec::new(),
        remote_spm_packages: Vec::new(),
        targets: vec![ResolvedPbxTarget {
            id: "T1".into(),
            name: "Demo".into(),
            product_name: "Demo".into(),
            module_name: "Demo".into(),
            product_type: "com.apple.product-type.application".into(),
            bundle_id: "com.example.demo".into(),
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
            build_settings: base_settings,
            settings_diagnostics: Vec::new(),
        }],
        unsupported_inputs: Vec::new(),
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        cocoapods_pods_root: None,
        available_configurations: vec!["Debug".into()],
        test_target_ids: BTreeMap::new(),
    };

    let mut extra = BTreeMap::new();
    extra.insert(
        "OTHER_SWIFT_FLAGS".into(),
        "$(inherited) -Xfrontend -enable-implicit-dynamic".into(),
    );
    extra.insert(
        "OTHER_LDFLAGS".into(),
        "${inherited} -Wl,-interposable".into(),
    );
    extra.insert("OTHER_CFLAGS".into(), "$(inherited) -DNEW_ONLY".into());
    extra.insert("SWIFT_VERSION".into(), "6.0".into());

    apply_extra_build_settings_to_targets(&mut proj, &extra).unwrap();
    let bs = &proj.targets[0].build_settings;
    assert_eq!(
        bs.get("OTHER_SWIFT_FLAGS").map(String::as_str),
        Some("-DEXISTING_FLAG -DCOCOAPODS -Xfrontend -enable-implicit-dynamic"),
        "$(inherited) must preserve existing OTHER_SWIFT_FLAGS"
    );
    assert_eq!(
        bs.get("OTHER_LDFLAGS").map(String::as_str),
        Some("-ObjC -framework PodKit -Wl,-interposable"),
        "${{inherited}} must preserve existing OTHER_LDFLAGS"
    );
    assert_eq!(
        bs.get("OTHER_CFLAGS").map(String::as_str),
        Some("-DNEW_ONLY"),
        "absent inherited value must expand to empty cleanly"
    );
    assert_eq!(
        bs.get("SWIFT_VERSION").map(String::as_str),
        Some("6.0"),
        "non-inherited setting must still override"
    );
}

#[test]
fn swift_strict_concurrency_all_five_approachable_flags_and_cxx_interop() {
    for mode in ["minimal", "targeted", "complete"] {
        let mut settings = BTreeMap::new();
        settings.insert("SWIFT_STRICT_CONCURRENCY".into(), mode.into());
        settings.insert("SWIFT_APPROACHABLE_CONCURRENCY".into(), "YES".into());
        settings.insert("SWIFT_OBJC_INTEROP_MODE".into(), "ObjCxx".into());

        let mut flags = Vec::new();
        append_xcode_swift_concurrency_flags(&settings, &mut flags);
        let joined = flags.join(" ");
        assert!(
            joined.contains(&format!("-strict-concurrency={mode}")),
            "missing -strict-concurrency={mode} in {joined}"
        );
        for expected in [
            "DisableOutwardActorInference",
            "GlobalActorIsolatedTypesUsability",
            "InferIsolatedConformances",
            "InferSendableFromCaptures",
            "NonisolatedNonsendingByDefault",
        ] {
            assert!(
                joined.contains(&format!("-enable-upcoming-feature {expected}")),
                "missing approachable concurrency flag {expected} in {joined}"
            );
        }
        assert!(
            target_uses_cxx_interop(&settings),
            "SWIFT_OBJC_INTEROP_MODE=ObjCxx must enable C++ interop"
        );
    }

    let mut non_cxx = BTreeMap::new();
    non_cxx.insert("SWIFT_OBJC_INTEROP_MODE".into(), "objC".into());
    assert!(!target_uses_cxx_interop(&non_cxx));
}

#[test]
fn local_index_store_path_emitted_locally_and_suppressed_when_untrusted() {
    let work = Path::new("/tmp/xcloom-work-dir");
    assert_eq!(
        resolve_local_index_store_path(work, false, true),
        Some(work.join("Index.noindex").join("DataStore"))
    );
    assert_eq!(
        resolve_local_index_store_path(work, true, true),
        None,
        "untrusted_pr=true must strictly suppress -index-store-path"
    );
    assert_eq!(
        resolve_local_index_store_path(work, false, false),
        None,
        "allow_untrusted_plugins=false must strictly suppress -index-store-path"
    );
}

#[test]
fn string_catalog_generate_symbols_setting_cache_key_and_cas_execution() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let cache = td.path().join("cache");
    let dev = td.path().join("Dev");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(dev.join("usr/bin")).unwrap();

    let xcstrings = repo.join("Localizable.xcstrings");
    fs::write(
        &xcstrings,
        r#"{"sourceLanguage":"en","strings":{"hi":{"extractionState":"manual","localizations":{"en":{"stringUnit":{"state":"translated","value":"Hi"}}}}},"version":"1.0"}"#,
    )
    .unwrap();

    let mut target = ResolvedPbxTarget {
        id: "T".into(),
        name: "App".into(),
        product_name: "App".into(),
        module_name: "App".into(),
        product_type: "com.apple.product-type.application".into(),
        bundle_id: "com.example.app".into(),
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        deployment_target: "17.0".into(),
        explicit_deployment_target: None,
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
        sources: Vec::new(),
        header_search_dirs: Vec::new(),
        resources: vec![crate::pbxproj_build::PbxResourceItem::XcStrings(
            xcstrings.clone(),
        )],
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
        build_settings: BTreeMap::new(),
        settings_diagnostics: Vec::new(),
    };

    assert!(!target_generates_string_catalog_symbols(&target));
    for yes in ["YES", "yes", "1", "true", "TRUE"] {
        target
            .build_settings
            .insert("STRING_CATALOG_GENERATE_SYMBOLS".into(), yes.into());
        assert!(
            target_generates_string_catalog_symbols(&target),
            "failed for {yes}"
        );
    }
    for no in ["NO", "0", "false"] {
        target
            .build_settings
            .insert("STRING_CATALOG_GENERATE_SYMBOLS".into(), no.into());
        assert!(
            !target_generates_string_catalog_symbols(&target),
            "failed for {no}"
        );
    }

    let k_on = compute_xcstrings_symbols_cache_key(&xcstrings, &repo, "17A1", true).unwrap();
    let k_off = compute_xcstrings_symbols_cache_key(&xcstrings, &repo, "17A1", false).unwrap();
    let k_other_xcode =
        compute_xcstrings_symbols_cache_key(&xcstrings, &repo, "17B2", true).unwrap();
    assert_ne!(k_on, k_off);
    assert_ne!(k_on, k_other_xcode);

    // Mock `xcstringstool` recording invocations and generating `GeneratedStringSymbols_Localizable.swift`.
    let log_file = td.path().join("xcstringstool.log");
    let mock_tool = dev.join("usr/bin/xcstringstool");
    let script = format!(
        r#"#!/bin/sh
echo "$*" >> "{}"
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    --output-directory|-o) out="$2"; shift 2 ;;
    *) shift ;;
  esac
done
mkdir -p "$out"
cat > "$out/GeneratedStringSymbols_Localizable.swift" <<'SWIFT'
import Foundation
extension LocalizedStringResource {{ static var hi: LocalizedStringResource {{ "hi" }} }}
SWIFT
"#,
        log_file.display()
    );
    xcloom_test_support::write_cached_stub_script(&mock_tool, &script);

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
        swiftc_bin: mock_tool.clone(),
        swift_frontend_bin: None,
        swift_bin: mock_tool.clone(),
        clang_bin: mock_tool.clone(),
        ld_bin: mock_tool.clone(),
        ar_bin: mock_tool.clone(),
        actool_bin: mock_tool.clone(),
        ibtool_bin: None,
        metal_bin: None,
        metallib_bin: None,
        xcstringstool_bin: Some(mock_tool.clone()),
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
        platform_dev_dir: td.path().join("PlatDev"),
        xctest_agent_bin: None,
        testing_plugin_dir: None,
        swift_version: "6.4".into(),
        clang_version: "21.0".into(),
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

    let files = target_xcstrings_files(&target);
    let gen1 = generate_xcstrings_swift_symbols_cached(&files, &repo, &ctx).unwrap();
    assert_eq!(gen1.len(), 1);
    assert!(gen1[0]
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap()
        .ends_with("GeneratedStringSymbols_Localizable.swift"));
    assert!(gen1[0].is_file());
    let log_after_1 = fs::read_to_string(&log_file).unwrap();
    assert!(log_after_1.contains("generate-symbols"));
    assert!(log_after_1.contains("--language swift"));
    assert_eq!(log_after_1.lines().count(), 1);

    // Second call must hit CAS without re-invoking xcstringstool!
    let gen2 = generate_xcstrings_swift_symbols_cached(&files, &repo, &ctx).unwrap();
    assert_eq!(gen1, gen2);
    assert_eq!(fs::read_to_string(&log_file).unwrap().lines().count(), 1);
}

#[test]
fn hot_rebind_object_compiles_caches_and_new_swift_file_borrows_sibling_target_flags() {
    use super::hot::{compile_cached_hot_rebind_object, find_sibling_target_for_new_swift_file};

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let app_views = repo.join("App/Views");
    let spm_dir = repo.join("Packages/CoreKit/Sources/CoreKit");
    let spm_sub = spm_dir.join("Subfeature");
    let unrelated = td.path().join("outside");
    fs::create_dir_all(&app_views).unwrap();
    fs::create_dir_all(&spm_sub).unwrap();
    fs::create_dir_all(&unrelated).unwrap();

    let app_existing = app_views.join("HomeView.swift");
    let app_new_sibling = app_views.join("ProfileView.swift");
    let spm_existing = spm_dir.join("Engine.swift");
    let spm_new_nested = spm_sub.join("NewRule.swift");
    let outside_new = unrelated.join("Stray.swift");
    for p in [
        &app_existing,
        &app_new_sibling,
        &spm_existing,
        &spm_new_nested,
        &outside_new,
    ] {
        fs::write(p, "public func stub() {}\n").unwrap();
    }

    let app_entry = DirectHotTargetEntry {
        target_name: "DemoApp".into(),
        module_name: "DemoApp".into(),
        platform: "ios-simulator".into(),
        triple: "arm64-apple-ios17.0-simulator".into(),
        is_local_spm: false,
        swift_files_rel: vec!["App/Views/HomeView.swift".into()],
        target_source_dirs: vec![app_views.clone()],
        base_flags: vec!["-Xfrontend".into(), "-enable-implicit-dynamic".into()],
        ..DirectHotTargetEntry::default()
    };
    let spm_entry = DirectHotTargetEntry {
        target_name: "CoreKit".into(),
        module_name: "CoreKit".into(),
        platform: "ios-simulator".into(),
        triple: "arm64-apple-ios17.0-simulator".into(),
        is_local_spm: true,
        swift_files_rel: vec!["Packages/CoreKit/Sources/CoreKit/Engine.swift".into()],
        target_source_dirs: vec![spm_dir.clone()],
        base_flags: vec![
            "-DSWIFT_PACKAGE".into(),
            "-Xfrontend".into(),
            "-enable-implicit-dynamic".into(),
        ],
        ..DirectHotTargetEntry::default()
    };

    let targets: Vec<&DirectHotTargetEntry> = vec![&app_entry, &spm_entry];
    let matched_app = find_sibling_target_for_new_swift_file(&targets, &repo, &app_new_sibling)
        .expect("new sibling file in App/Views must resolve to DemoApp");
    assert_eq!(matched_app.module_name, "DemoApp");

    let matched_spm = find_sibling_target_for_new_swift_file(&targets, &repo, &spm_new_nested)
        .expect("new nested file under local SPM target must resolve to CoreKit");
    assert_eq!(matched_spm.module_name, "CoreKit");
    assert!(matched_spm.is_local_spm);

    assert!(
        find_sibling_target_for_new_swift_file(&targets, &repo, &outside_new).is_none(),
        "file outside repo and target dirs must not match"
    );

    // Verify `compile_cached_hot_rebind_object` compiles `XCLOOM_HOT_REBIND_C` once and reuses cache.
    let hot_dir = td.path().join("hot");
    fs::create_dir_all(&hot_dir).unwrap();
    let log_file = td.path().join("clang.log");
    let mock_clang = td.path().join("mock-clang");
    let script = format!(
        r#"#!/bin/sh
echo "$*" >> "{}"
out=""
src=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    *.c) src="$1"; shift ;;
    *) shift ;;
  esac
done
grep -q "xcloom_hot_rebind_init" "$src" || exit 2
grep -q "xcloom_last_rebound_swift_count" "$src" || exit 3
printf 'OBJ' > "$out"
"#,
        log_file.display()
    );
    xcloom_test_support::write_cached_stub_script(&mock_clang, &script);

    let obj1 = compile_cached_hot_rebind_object(
        &mock_clang,
        td.path(),
        &td.path().join("SDK"),
        "arm64-apple-ios17.0-simulator",
        false,
        &hot_dir,
        "run1",
        &xcloom_core::process_guard::WaitLimits::default(),
    )
    .unwrap();
    assert!(obj1.is_file());
    let obj2 = compile_cached_hot_rebind_object(
        &mock_clang,
        td.path(),
        &td.path().join("SDK"),
        "arm64-apple-ios17.0-simulator",
        false,
        &hot_dir,
        "run2",
        &xcloom_core::process_guard::WaitLimits::default(),
    )
    .unwrap();
    assert_eq!(obj1, obj2);
    let clang_log = fs::read_to_string(&log_file).unwrap();
    assert_eq!(
        clang_log.lines().count(),
        1,
        "cached hot_rebind.o must not re-run clang"
    );
    assert!(clang_log.contains("-target arm64-apple-ios17.0-simulator"));

    // Verify `SpmBuildTuning` propagates hot-ready mode cleanly from both `extra_build_settings` and `with_hot_ready`.
    let mut extra_hot = BTreeMap::new();
    extra_hot.insert(
        "OTHER_SWIFT_FLAGS".into(),
        "$(inherited) -Xfrontend -enable-implicit-dynamic".into(),
    );
    assert!(SpmBuildTuning::from_build_settings(&extra_hot, true, "arm64").hot_ready);
    assert!(!SpmBuildTuning::from_build_settings(&BTreeMap::new(), true, "arm64").hot_ready);
    assert!(
        SpmBuildTuning::from_build_settings(&BTreeMap::new(), true, "arm64")
            .with_hot_ready(true)
            .hot_ready
    );

    // Verify `persist_app_hot_index` persists local SwiftPM targets with real module_name & flags.
    let work_dir = td.path().join("work-hot-idx");
    let cache_dir = td.path().join("cache-hot-idx");
    fs::create_dir_all(&work_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    let opts = MacosDirectBuildOptions::new(&repo, &work_dir, &cache_dir);
    let tc = MacosDirectToolchain {
        developer_dir: td.path().join("Dev"),
        toolchain_usr_dir: td.path().join("Dev/usr"),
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
        coremlc_bin: None,
        scntool_bin: None,
        dsymutil_bin: None,
        lipo_bin: None,
        strip_bin: None,
        appintents_processor_bin: None,
        appintents_nl_processor_bin: None,
        platform_dev_dir: td.path().join("PlatDev"),
        xctest_agent_bin: None,
        testing_plugin_dir: None,
        swift_version: "6.4".into(),
        clang_version: "21.0".into(),
        frontend_plugin_args: Vec::new(),
    };
    let stat_cache = StatHashCache::in_memory();
    let hdr_cache = std::sync::Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: &cache_dir,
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
    let mut spm_compiled = CompiledSpmGraphOut::default();
    spm_compiled.built_targets.insert(
        "corekit::CoreKit".into(),
        BuiltDirectSpmTarget {
            key: "corekit::CoreKit".into(),
            module_name: "CoreKit".into(),
            archive_path: None,
            archive_digest: None,
            swiftmodule_dir: None,
            swiftmodule_digest: None,
            abi_pruned: false,
            recompiled_this_build: false,
            public_headers_dir: None,
            modulemap_path: None,
            resource_bundle: None,
            resource_bundle_digest: String::new(),
            macro_plugins: Vec::new(),
            xcframeworks: Vec::new(),
            linker_frameworks: Vec::new(),
            linker_libraries: Vec::new(),
            has_cxx: false,
            has_objc: false,
            hot_entry: Some(spm_entry.clone()),
            dynamic_framework_bundle: None,
            dynamic_framework_product_name: None,
            dynamic_framework_digest: None,
            dynamic_framework_transitive_only: false,
            dynamic_framework_is_promoted: false,
            compile_framework_dir: None,
        },
    );
    persist_app_hot_index(PersistAppHotIndexSpec {
        opts: &opts,
        source_root: &repo,
        ctx: &ctx,
        proj_and_app: None,
        main_hot_entry: Some(app_entry.clone()),
        built_deps: &BTreeMap::new(),
        spm_compiled: &spm_compiled,
        app_paths: (
            &work_dir.join("DemoApp.app"),
            &work_dir.join("DemoApp.app/DemoApp"),
        ),
    });
    let idx: DirectHotIndex =
        serde_json::from_str(&fs::read_to_string(work_dir.join("hot-index.json")).unwrap())
            .unwrap();
    let persisted_spm = idx
        .targets
        .iter()
        .find(|t| t.is_local_spm && t.module_name == "CoreKit")
        .expect("local SwiftPM target must be persisted in hot-index.json");
    assert!(persisted_spm
        .base_flags
        .iter()
        .any(|f| f == "-enable-implicit-dynamic"));
    assert!(persisted_spm.app_bundle_path.as_os_str().is_empty());
    assert_eq!(
        persisted_spm.baseline_host_images,
        vec![BaselineHostImage {
            app_bundle_path: work_dir.join("DemoApp.app"),
            executable_path: work_dir.join("DemoApp.app/DemoApp"),
        }]
    );
}

#[test]
fn swift_and_clang_compile_emit_index_store_path_locally_and_cxx_interop() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let work = td.path().join("work");
    let cache = td.path().join("cache");
    let idx_dir = work.join("Index.noindex/DataStore");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(&work).unwrap();
    fs::create_dir_all(&cache).unwrap();
    fs::create_dir_all(&idx_dir).unwrap();

    let swift_src = repo.join("Sources/App.swift");
    let c_src = repo.join("Sources/Bridge.c");
    fs::write(&swift_src, "public func hello() {}\n").unwrap();
    fs::write(&c_src, "int bridge_val(void) { return 1; }\n").unwrap();

    let swift_log = td.path().join("swiftc.log");
    let clang_log = td.path().join("clang.log");
    let mock_swiftc = td.path().join("mock-swiftc");
    let mock_clang = td.path().join("mock-clang");
    xcloom_test_support::write_cached_stub_script(
        &mock_swiftc,
        &format!(
            r#"#!/bin/sh
echo "$*" >> "{}"
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    *) shift ;;
  esac
done
[ -n "$out" ] && mkdir -p "$(dirname "$out")" && printf 'OBJ' > "$out"
"#,
            swift_log.display()
        ),
    );
    xcloom_test_support::write_cached_stub_script(
        &mock_clang,
        &format!(
            r#"#!/bin/sh
echo "$*" >> "{}"
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    *) shift ;;
  esac
done
[ -n "$out" ] && mkdir -p "$(dirname "$out")" && printf 'OBJ' > "$out"
"#,
            clang_log.display()
        ),
    );

    let tc = MacosDirectToolchain {
        developer_dir: td.path().join("Dev"),
        toolchain_usr_dir: td.path().join("Dev/usr"),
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
        swiftc_bin: mock_swiftc,
        swift_frontend_bin: None,
        swift_bin: PathBuf::from("/usr/bin/true"),
        clang_bin: mock_clang,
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
        coremlc_bin: None,
        scntool_bin: None,
        dsymutil_bin: None,
        lipo_bin: None,
        strip_bin: None,
        appintents_processor_bin: None,
        appintents_nl_processor_bin: None,
        platform_dev_dir: td.path().join("PlatDev"),
        xctest_agent_bin: None,
        testing_plugin_dir: None,
        swift_version: "6.4".into(),
        clang_version: "21.0".into(),
        frontend_plugin_args: Vec::new(),
    };
    let tc_domain = [0x42u8; 32];
    let stat_cache = StatHashCache::in_memory();
    let hdr_cache = std::sync::Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();

    let mut build_settings = BTreeMap::new();
    build_settings.insert("SWIFT_OBJC_INTEROP_MODE".into(), "objcxx".into());
    build_settings.insert("SWIFT_STRICT_CONCURRENCY".into(), "targeted".into());
    build_settings.insert("SWIFT_APPROACHABLE_CONCURRENCY".into(), "YES".into());
    let pbx_swift = crate::pbxproj_build::PbxSourceFile {
        path: swift_src.clone(),
        language: crate::pbxproj_build::SourceLanguage::Swift,
        compiler_flags: Vec::new(),
    };
    let target = ResolvedPbxTarget {
        id: "T_CXX".into(),
        name: "CxxApp".into(),
        product_name: "CxxApp".into(),
        module_name: "CxxApp".into(),
        product_type: "com.apple.product-type.application".into(),
        bundle_id: "com.example.cxx".into(),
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
        sources: vec![pbx_swift.clone()],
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
    };

    // 1. Local trusted build (`index_store_path: Some(&idx_dir)`): emits `-index-store-path` & C++ interop!
    let ctx_local = DirectBuildCtx {
        tc: &tc,
        tc_domain: Some(&tc_domain),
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
        index_store_path: Some(&idx_dir),
        mat_dir: None,
    };
    let sw_slice = [&pbx_swift];
    compile_swift_target_direct(
        &SwiftTargetCompileSpec {
            target: &target,
            swift_files: &sw_slice,
            extra_generated_swift: &[],
            source_root: &repo,
            target_work_dir: &work.join("t1"),
            triple: "arm64-apple-ios17.0-simulator",
            is_debug: true,
            is_appex: false,
            emit_debug_info: true,
            emit_module: false,
            objc_header_name: None,
            effective_header_dirs: &[],
            dep_swiftmodules: &[],
            dep_modulemaps: &[],
            dep_framework_dirs: &[],
            underlying_framework_dir: None,
            resolved_xcframeworks: &[],
            host_plugin_flags: &[],
            target_macro_plugins: &[],
            extra_c_defs: &[],
            jobs_override: Some(1),
            budget_tier: 0,
            has_recompiled_abi_pruned_dep: false,
        },
        &ctx_local,
    )
    .unwrap();
    let sw_args = fs::read_to_string(&swift_log).unwrap();
    assert!(
        sw_args.contains("-cxx-interoperability-mode=default"),
        "{sw_args}"
    );
    assert!(
        sw_args.contains("-strict-concurrency=targeted"),
        "{sw_args}"
    );
    assert!(
        sw_args.contains("-enable-upcoming-feature DisableOutwardActorInference"),
        "{sw_args}"
    );
    assert!(
        sw_args.contains(&format!("-index-store-path {}", idx_dir.display())),
        "local Swift compile must pass -index-store-path: {sw_args}"
    );

    compile_c_file_cached_direct_for_target(
        &target.name,
        &CCompileSpec {
            src: &c_src,
            source_root: &repo,
            work_root: Some(&work),
            flags: &["-target".into(), "arm64-apple-ios17.0-simulator".into()],
            unhashed_flags: &[],
            hdr_fingerprint: &[0u8; 32],
            use_global_cache: false,
            normalizer: None,
        },
        &ctx_local,
    )
    .unwrap();
    let cl_args = fs::read_to_string(&clang_log).unwrap();
    assert!(
        cl_args.contains(&format!("-index-store-path {}", idx_dir.display())),
        "local Clang compile must pass -index-store-path: {cl_args}"
    );

    // 2. Untrusted PR build (`index_store_path: None`): strictly omits `-index-store-path`!
    let cache2 = td.path().join("cache2");
    fs::create_dir_all(&cache2).unwrap();
    fs::write(&swift_log, "").unwrap();
    fs::write(&clang_log, "").unwrap();
    let ctx_untrusted = DirectBuildCtx {
        cache_dir: &cache2,
        index_store_path: None,
        mat_dir: None,
        ..ctx_local
    };
    compile_swift_target_direct(
        &SwiftTargetCompileSpec {
            target: &target,
            swift_files: &sw_slice,
            extra_generated_swift: &[],
            source_root: &repo,
            target_work_dir: &work.join("t2"),
            triple: "arm64-apple-ios17.0-simulator",
            is_debug: true,
            is_appex: false,
            emit_debug_info: true,
            emit_module: false,
            objc_header_name: None,
            effective_header_dirs: &[],
            dep_swiftmodules: &[],
            dep_modulemaps: &[],
            dep_framework_dirs: &[],
            underlying_framework_dir: None,
            resolved_xcframeworks: &[],
            host_plugin_flags: &[],
            target_macro_plugins: &[],
            extra_c_defs: &[],
            jobs_override: Some(1),
            budget_tier: 0,
            has_recompiled_abi_pruned_dep: false,
        },
        &ctx_untrusted,
    )
    .unwrap();
    compile_c_file_cached_direct_for_target(
        &target.name,
        &CCompileSpec {
            src: &c_src,
            source_root: &repo,
            work_root: Some(&work),
            flags: &["-target".into(), "arm64-apple-ios17.0-simulator".into()],
            unhashed_flags: &[],
            hdr_fingerprint: &[0u8; 32],
            use_global_cache: false,
            normalizer: None,
        },
        &ctx_untrusted,
    )
    .unwrap();
    assert!(
        !fs::read_to_string(&swift_log)
            .unwrap()
            .contains("-index-store-path"),
        "untrusted Swift compile must omit -index-store-path"
    );
    assert!(
        !fs::read_to_string(&clang_log)
            .unwrap()
            .contains("-index-store-path"),
        "untrusted Clang compile must omit -index-store-path"
    );
}

#[test]
fn shadow_clone_sync_preserves_source_mtime_handles_readonly_and_symlinks() {
    let td = tempfile::tempdir().unwrap();
    let src_dir = td.path().join("src");
    let shadow_dir = td.path().join("shadow");
    fs::create_dir_all(&src_dir).unwrap();

    let src_a = src_dir.join("A.swift");
    let src_ro = src_dir.join("ReadOnly.swift");
    let src_real = src_dir.join("RealTarget.swift");
    let src_link = src_dir.join("Linked.swift");
    fs::write(&src_a, b"public let a = 1\n").unwrap();
    fs::write(&src_ro, b"public let ro = 1\n").unwrap();
    fs::write(&src_real, b"public let linked = 42\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("RealTarget.swift", &src_link).unwrap();

    let old_src_mtime = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    set_path_mtime(&src_a, old_src_mtime, true);
    set_path_mtime(&src_ro, old_src_mtime, true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&src_ro, fs::Permissions::from_mode(0o444)).unwrap();
    }

    let sh_a = shadow_dir.join("A.swift");
    let sh_ro = shadow_dir.join("ReadOnly.swift");
    let sh_link = shadow_dir.join("Linked.swift");

    let ha1 = hash_bytes_hex(b"public let a = 1\n");
    let hro1 = hash_bytes_hex(b"public let ro = 1\n");
    let hlink = hash_bytes_hex(b"public let linked = 42\n");
    let future_priors = UNIX_EPOCH + Duration::from_secs(1_700_001_000);

    // 1. Initial clone sync bumps shadow mtime strictly past `priors_mtime` WITHOUT mutating src mtime!
    assert!(
        sync_shadow_file_clone_if_changed(&src_a, &sh_a, &ha1, None, Some(future_priors)).unwrap()
    );
    assert_eq!(fs::read(&sh_a).unwrap(), b"public let a = 1\n");
    assert!(fs::metadata(&sh_a).unwrap().modified().unwrap() > future_priors);
    assert_eq!(
        fs::metadata(&src_a).unwrap().modified().unwrap(),
        old_src_mtime,
        "APFS clone shadow mtime bump must NEVER mutate original source file mtime"
    );

    // 2. Unchanged repeat returns Ok(false) and preserves shadow mtime.
    let sh_a_mt = fs::metadata(&sh_a).unwrap().modified().unwrap();
    assert!(!sync_shadow_file_clone_if_changed(
        &src_a,
        &sh_a,
        &ha1,
        Some(&ha1),
        Some(future_priors)
    )
    .unwrap());
    assert_eq!(fs::metadata(&sh_a).unwrap().modified().unwrap(), sh_a_mt);

    // 3. Read-only source file clones cleanly and bumps mtime via utimensat without EACCES.
    assert!(
        sync_shadow_file_clone_if_changed(&src_ro, &sh_ro, &hro1, None, Some(future_priors))
            .unwrap()
    );
    assert_eq!(fs::read(&sh_ro).unwrap(), b"public let ro = 1\n");
    assert!(fs::metadata(&sh_ro).unwrap().modified().unwrap() > future_priors);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&src_ro, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&sh_ro, fs::Permissions::from_mode(0o644)).unwrap();
    }

    // 4. Relative symlink source is dereferenced into a regular shadow file (never dangling!).
    #[cfg(unix)]
    {
        assert!(
            sync_shadow_file_clone_if_changed(&src_link, &sh_link, &hlink, None, None).unwrap()
        );
        assert!(
            !fs::symlink_metadata(&sh_link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "shadow file for relative symlink source must be a regular file"
        );
        assert_eq!(fs::read(&sh_link).unwrap(), b"public let linked = 42\n");
    }
}

fn perf_test_tc(root: &Path) -> MacosDirectToolchain {
    MacosDirectToolchain {
        developer_dir: root.join("Dev"),
        toolchain_usr_dir: root.join("Dev/usr"),
        platform: ApplePlatform::IosSimulator,
        sdk_path: root.join("SDK"),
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
        coremlc_bin: None,
        scntool_bin: None,
        dsymutil_bin: None,
        lipo_bin: None,
        strip_bin: None,
        appintents_processor_bin: None,
        appintents_nl_processor_bin: None,
        platform_dev_dir: root.join("PlatDev"),
        xctest_agent_bin: None,
        testing_plugin_dir: None,
        swift_version: "6.4".into(),
        clang_version: "21.0".into(),
        frontend_plugin_args: Vec::new(),
    }
}

#[test]
fn compute_swift_target_cache_key_fast_returns_exact_per_file_digests_and_lengths() {
    use sha2::{Digest, Sha256};

    let td = tempfile::tempdir().unwrap();
    let f1 = td.path().join("Alpha.swift");
    let f2 = td.path().join("Beta.swift");
    let b1 = b"public struct Alpha { let x = 1 }\n";
    let b2 = b"public struct Beta { let y = \"hello world\" }\n";
    fs::write(&f1, b1).unwrap();
    fs::write(&f2, b2).unwrap();

    let tc = perf_test_tc(td.path());
    let tc_domain = [7u8; 32];
    let stat_cache = StatHashCache::in_memory();
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: Some(&tc_domain),
        cache_dir: td.path(),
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

    let files = vec![f1.clone(), f2.clone()];
    let (key, digests) = compute_swift_target_cache_key_fast(
        &SwiftKeyInputs {
            tag: b"single-pass\0",
            source_root: td.path(),
            flags: &[],
            application_extension_api_only: false,
            llvm_lto: LlvmLtoMode::Off,
            objc_header_name: None,
            macro_digests: &[],
            bridging_header: None,
            dep_swiftmodules: &[],
            dep_modulemaps: &[],
            header_dirs: &[],
            swift_files: &files,
            underlying_module_digest: None,
            dep_frameworks_digest: None,
            xcframework_digests: &[],
        },
        None,
        &ctx,
    )
    .unwrap();
    assert!(!key.is_empty());
    assert_eq!(digests.len(), 2);
    let exp1: [u8; 32] = Sha256::digest(b1).into();
    let exp2: [u8; 32] = Sha256::digest(b2).into();
    assert_eq!(digests[0], (exp1, b1.len() as u64));
    assert_eq!(digests[1], (exp2, b2.len() as u64));
}

#[test]
fn dag_ready_queue_preserves_topological_order_bypasses_stragglers_and_never_deadlocks() {
    use super::app_build::run_dag_ready_queue;
    use std::sync::atomic::{AtomicBool, Ordering};

    // 1. Straggler bypass: Node 0 blocks until Node 2 finishes, Node 1 is a fast root, and Node 2
    //    depends ONLY on Node 1. Node 2 MUST start and finish BEFORE Node 0 completes (impossible
    //    with wave barriers, which would deadlock until the safety timeout).
    let node0_done = AtomicBool::new(false);
    let node1_done = AtomicBool::new(false);
    let node2_ran_before_node0_finished = AtomicBool::new(false);
    let node2_gate = (std::sync::Mutex::new(false), std::sync::Condvar::new());
    let deps_bypass = vec![vec![], vec![], vec![1]];
    let out = run_dag_ready_queue(&deps_bypass, 4, |idx| {
        match idx {
            0 => {
                let (lock, cvar) = &node2_gate;
                let guard = lock.lock().unwrap();
                let _ = cvar.wait_timeout_while(guard, Duration::from_secs(2), |done| !*done);
                node0_done.store(true, Ordering::Release);
            }
            1 => {
                node1_done.store(true, Ordering::Release);
            }
            2 => {
                assert!(
                    node1_done.load(Ordering::Acquire),
                    "node 2 must not start before its dependency node 1 finishes"
                );
                if !node0_done.load(Ordering::Acquire) {
                    node2_ran_before_node0_finished.store(true, Ordering::Release);
                }
                let (lock, cvar) = &node2_gate;
                *lock.lock().unwrap() = true;
                cvar.notify_all();
            }
            _ => unreachable!(),
        }
        Ok(idx * 10)
    })
    .unwrap();
    assert_eq!(out, vec![0, 10, 20]);
    assert!(
        node2_ran_before_node0_finished.load(Ordering::Acquire),
        "dynamic DAG ready-queue must launch node 2 immediately when node 1 finishes, without waiting for straggler node 0"
    );

    // 2. Diamond + multi-level DAG under both 1-worker and 8-worker pools: strict topological order!
    //    0 -> {1, 2} -> 3 -> {4, 5} -> 6
    let diamond = vec![
        vec![],
        vec![0],
        vec![0],
        vec![1, 2],
        vec![3],
        vec![3],
        vec![4, 5],
    ];
    for workers in [1usize, 8usize] {
        let done: Vec<AtomicBool> = (0..diamond.len()).map(|_| AtomicBool::new(false)).collect();
        let vals = run_dag_ready_queue(&diamond, workers, |u| {
            for &d in &diamond[u] {
                assert!(
                    done[d].load(Ordering::Acquire),
                    "node {u} started before dependency {d} completed (workers={workers})"
                );
            }
            std::thread::sleep(Duration::from_millis(2));
            done[u].store(true, Ordering::Release);
            Ok(u)
        })
        .unwrap();
        assert_eq!(vals, vec![0, 1, 2, 3, 4, 5, 6]);
    }

    // 3. Fail-fast error propagation without deadlocking blocked dependents.
    let err_dag = vec![vec![], vec![0], vec![1]];
    let err = run_dag_ready_queue(&err_dag, 4, |u| -> anyhow::Result<usize> {
        if u == 0 {
            anyhow::bail!("synthetic failure in node 0");
        }
        Ok(u)
    })
    .unwrap_err();
    assert!(err.to_string().contains("synthetic failure in node 0"));

    // 4. Malformed cycle (0 <-> 1) falls back cleanly instead of deadlocking.
    let cycle_dag = vec![vec![1], vec![0]];
    let cyc = run_dag_ready_queue(&cycle_dag, 4, |u| Ok(u + 1)).unwrap();
    assert_eq!(cyc, vec![1, 2]);
}

#[test]
fn dep_path_normalizer_concurrent_shared_equivalence_and_clang_batch_threshold() {
    use std::sync::Arc;

    let td = tempfile::tempdir().unwrap();
    let src_root = td.path().join("repo");
    let work_root = td.path().join("dd/direct-build");
    let cas_root = td.path().join("cas");
    let spm_root = td.path().join("dd/SourcePackages");
    let mod_cache = td.path().join("modcache");
    fs::create_dir_all(src_root.join("Sources/App")).unwrap();
    fs::create_dir_all(work_root.join("targets/Debug/Core")).unwrap();
    fs::create_dir_all(cas_root.join("clang")).unwrap();
    fs::create_dir_all(spm_root.join("checkouts/GRDB/Sources")).unwrap();
    fs::create_dir_all(&mod_cache).unwrap();

    let h_src = src_root.join("Sources/App/Bridge.h");
    let h_work = work_root.join("targets/Debug/Core/Core-Swift.h");
    let h_cas = cas_root.join("clang/gen.h");
    let h_spm = spm_root.join("checkouts/GRDB/Sources/sqlite3.h");
    for p in [&h_src, &h_work, &h_cas, &h_spm] {
        fs::write(p, b"// hdr\n").unwrap();
    }

    let tc = perf_test_tc(td.path());
    let shared = Arc::new(
        DepPathNormalizer::new(
            &src_root,
            Some(&src_root),
            Some(&work_root),
            &cas_root,
            &tc,
            &mod_cache,
        )
        .with_source_packages_dirs(std::slice::from_ref(&spm_root)),
    );
    let reference = DepPathNormalizer::new(
        &src_root,
        Some(&src_root),
        Some(&work_root),
        &cas_root,
        &tc,
        &mod_cache,
    )
    .with_source_packages_dirs(std::slice::from_ref(&spm_root));

    let sample_paths = vec![h_src.clone(), h_work.clone(), h_cas.clone(), h_spm.clone()];
    let sample_dirs = vec![
        src_root.join("Sources/App"),
        work_root.join("targets/Debug/Core"),
        spm_root.join("checkouts/GRDB/Sources"),
    ];
    let sample_flags = vec![
        format!("-I{}", src_root.join("Sources/App").display()),
        format!("-fmodule-map-file={}/module.modulemap", work_root.display()),
    ];

    let exp_norm: Vec<_> = sample_paths
        .iter()
        .map(|p| reference.normalize(p, None))
        .collect();
    let exp_dirs: Vec<_> = sample_dirs
        .iter()
        .map(|d| reference.normalize_search_dir(d))
        .collect();
    let exp_flags: Vec<_> = sample_flags
        .iter()
        .map(|f| reference.normalize_flag_arg(f))
        .collect();

    std::thread::scope(|s| {
        for _ in 0..16 {
            let norm = Arc::clone(&shared);
            let paths = &sample_paths;
            let dirs = &sample_dirs;
            let flags = &sample_flags;
            let e_norm = &exp_norm;
            let e_dirs = &exp_dirs;
            let e_flags = &exp_flags;
            s.spawn(move || {
                for _ in 0..32 {
                    for (p, exp) in paths.iter().zip(e_norm.iter()) {
                        assert_eq!(&norm.normalize(p, None), exp);
                    }
                    for (d, exp) in dirs.iter().zip(e_dirs.iter()) {
                        assert_eq!(&norm.normalize_search_dir(d), exp);
                    }
                    for (f, exp) in flags.iter().zip(e_flags.iter()) {
                        assert_eq!(&norm.normalize_flag_arg(f), exp);
                    }
                }
            });
        }
    });

    // Verify cold all-miss Clang batch threshold = 4 vs partial-warm threshold = 12.
    assert_eq!(clang_group_batch_threshold(4, 4), 4);
    assert_eq!(clang_group_batch_threshold(7, 7), 4);
    assert_eq!(clang_group_batch_threshold(11, 11), 4);
    assert_eq!(clang_group_batch_threshold(4, 10), 12);
    assert_eq!(clang_group_batch_threshold(11, 20), 12);
    assert_eq!(clang_group_batch_threshold(12, 20), 12);
}

#[test]
fn xcstrings_cas_entry_hashes_via_stat_cache() {
    use std::sync::atomic::Ordering;

    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("Localizable.xcstrings");
    fs::write(
        &src,
        r#"{"sourceLanguage":"en","strings":{"hello":{"localizations":{"en":{"stringUnit":{"state":"translated","value":"Hello"}}}}},"version":"1.0"}"#,
    )
    .unwrap();
    let tc = perf_test_tc(td.path());
    let stat_cache = StatHashCache::in_memory();
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: td.path(),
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

    let (k1, entry1) = compile_xcstrings_to_cas_entry(&src, td.path(), &ctx).unwrap();
    assert!(entry1.is_dir());
    assert!(
        stat_cache.snapshot_touched_paths().contains(&src),
        "compile_xcstrings_to_cas_entry must hash via stat_cache.hash_file"
    );
    let (k2, entry2) = compile_xcstrings_to_cas_entry(&src, td.path(), &ctx).unwrap();
    assert_eq!(k1, k2);
    assert_eq!(entry1, entry2);
    assert_eq!(counters.hits.load(Ordering::Relaxed), 1);
}

#[test]
fn embed_app_nested_bundles_parallel_stages_frameworks_appex_and_spm_bundles_deterministically() {
    use super::app_bundle::{
        embed_app_nested_bundles, AppBundleAssembleSpec, AppBundleLayout, CompiledMainAppObjects,
    };

    let td = tempfile::tempdir().unwrap();
    let app_dir = td.path().join("Demo.app");
    let layout = AppBundleLayout::new(&app_dir, "Demo", ApplePlatform::IosSimulator);
    layout.ensure_dirs().unwrap();

    // Create 2 frameworks, 1 appex, 2 SPM resource bundles, and 1 stale framework to prune.
    let fw1_src = td.path().join("src/CoreKit.framework");
    let fw2_src = td.path().join("src/UIKitExt.framework");
    let ext_src = td.path().join("src/ShareExt.appex");
    let spm1_src = td.path().join("src/PkgA_Core.bundle");
    let spm2_src = td.path().join("src/PkgB_UI.bundle");
    for (dir, file, bytes) in [
        (&fw1_src, "CoreKit", b"fw1-macho".as_slice()),
        (&fw2_src, "UIKitExt", b"fw2-macho".as_slice()),
        (&ext_src, "ShareExt", b"ext-macho".as_slice()),
        (&spm1_src, "data.json", b"{\"a\":1}".as_slice()),
        (&spm2_src, "theme.json", b"{\"b\":2}".as_slice()),
    ] {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join(file), bytes).unwrap();
    }
    super::link::set_exec_permissions(&ext_src.join("ShareExt")).unwrap();
    fs::create_dir_all(app_dir.join("Frameworks/Obsolete.framework")).unwrap();
    fs::write(
        app_dir.join("Frameworks/Obsolete.framework/Obsolete"),
        b"old",
    )
    .unwrap();

    let mk_dep =
        |id: &str, name: &str, ptype: &str, fw: Option<PathBuf>, appex: Option<PathBuf>| {
            (
                id.to_string(),
                BuiltDirectTarget {
                    module_name: name.to_string(),
                    product_name: name.to_string(),
                    bundle_id: format!("com.test.{name}"),
                    short_version: "1.0".into(),
                    product_type: ptype.to_string(),
                    link_path: None,
                    unstripped_macho_path: None,
                    swiftmodule_dir: None,
                    swiftmodule_abi_digest: None,
                    swiftmodule_abi_pruned: false,
                    swift_recompiled_this_build: false,
                    dynamic_export_digest: None,
                    is_mergeable: false,
                    public_header_dirs: Vec::new(),
                    compile_framework_dir: None,
                    modulemap_path: None,
                    framework_bundle: fw,
                    appex_bundle: appex,
                    resource_bundle: None,
                    bundle_digest: format!("dig-{name}"),
                    explicit_entitlements: None,
                    resolved_xcframeworks: Vec::new(),
                    has_cxx: false,
                    pre_signed: false,
                    embedded_profile_bundle_id: None,
                    embedded_dynamic_spm_frameworks: Vec::new(),
                    hot_entry: None,
                },
            )
        };
    let built_deps = BTreeMap::from([
        mk_dep(
            "FW1",
            "CoreKit",
            "com.apple.product-type.framework",
            Some(fw1_src.clone()),
            None,
        ),
        mk_dep(
            "FW2",
            "UIKitExt",
            "com.apple.product-type.framework",
            Some(fw2_src.clone()),
            None,
        ),
        mk_dep(
            "EXT1",
            "ShareExt",
            "com.apple.product-type.app-extension",
            None,
            Some(ext_src.clone()),
        ),
    ]);
    let mk_spm = |key: &str, path: PathBuf, dig: &str| BuiltDirectSpmTarget {
        key: key.to_string(),
        module_name: key.to_string(),
        archive_path: None,
        archive_digest: None,
        swiftmodule_dir: None,
        swiftmodule_digest: None,
        abi_pruned: false,
        recompiled_this_build: false,
        public_headers_dir: None,
        modulemap_path: None,
        resource_bundle: Some(path),
        resource_bundle_digest: dig.to_string(),
        macro_plugins: Vec::new(),
        xcframeworks: Vec::new(),
        linker_frameworks: Vec::new(),
        linker_libraries: Vec::new(),
        has_cxx: false,
        has_objc: false,
        hot_entry: None,
        dynamic_framework_bundle: None,
        dynamic_framework_product_name: None,
        dynamic_framework_digest: None,
        dynamic_framework_transitive_only: false,
        dynamic_framework_is_promoted: false,
        compile_framework_dir: None,
    };
    let target = ResolvedPbxTarget {
        id: "APP".into(),
        name: "Demo".into(),
        product_name: "Demo".into(),
        module_name: "Demo".into(),
        product_type: "com.apple.product-type.application".into(),
        bundle_id: "com.test.demo".into(),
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
        dependency_target_ids: vec!["FW1".into(), "FW2".into(), "EXT1".into()],
        dep_embed_subdirs: Default::default(),
        dep_keep_headers: Default::default(),
        swift_package_products: Vec::new(),
        embedded_spm_products: Vec::new(),
        embedded_xcframeworks: Vec::new(),
        build_settings: BTreeMap::new(),
        settings_diagnostics: Vec::new(),
    };
    let proj = PbxProject {
        pbxproj_path: td.path().join("Demo.xcodeproj/project.pbxproj"),
        source_root: td.path().to_path_buf(),
        local_spm_packages: Vec::new(),
        remote_spm_packages: Vec::new(),
        targets: vec![target.clone()],
        unsupported_inputs: Vec::new(),
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        cocoapods_pods_root: None,
        available_configurations: vec!["Debug".into()],
        test_target_ids: BTreeMap::new(),
    };
    let inputs = TargetCompileInputs {
        device_families: vec!["iphone".into()],
        dev_lang: "en".into(),
        effective_header_dirs: Vec::new(),
        dep_swiftmodules: Vec::new(),
        dep_modulemaps: Vec::new(),
        dep_framework_dirs: Vec::new(),
        has_recompiled_abi_pruned_dep: false,
        target_spm_deps: vec![
            mk_spm("PkgA::Core", spm1_src, "spm-dig-1"),
            mk_spm("PkgB::UI", spm2_src, "spm-dig-2"),
        ],
        transitive_dep_spm_deps: Vec::new(),
        appex_promoted_spm_deps: Vec::new(),
        resolved_xcframeworks: Vec::new(),
        target_macro_plugins: Vec::new(),
        extra_c_defs: Vec::new(),
        extra_cflags: Vec::new(),
        extra_cxxflags: Vec::new(),
    };
    let compiled = CompiledMainAppObjects {
        extra_generated_swift: Vec::new(),
        object_files: Vec::new(),
        const_values_files: Vec::new(),
        compiled_swift_sources: Vec::new(),
        swiftmodule_dir: None,
        swift_compile_cwd: None,
        swift_base_flags: None,
        swift_inc_dir: None,
        swift_dep_search_args: Vec::new(),
        swift_header_and_bridge_args: Vec::new(),
    };
    let mut opts = MacosDirectBuildOptions::new(
        td.path().to_path_buf(),
        td.path().join("work"),
        td.path().join("cas"),
    );
    opts.code_sign = false;
    let prev_bstate = BundleIncrementalState {
        embedded_digests: BTreeMap::from([(
            "Frameworks/Obsolete.framework".into(),
            "old-dig".into(),
        )]),
        ..BundleIncrementalState::default()
    };
    let tc = perf_test_tc(td.path());
    let stat_cache = StatHashCache::in_memory();
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: td.path(),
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
    let spec = AppBundleAssembleSpec {
        target: &target,
        proj: &proj,
        opts: &opts,
        resolved_project_path: &opts.project_path,
        built_deps: &built_deps,
        built_watch_companions: &[],
        inputs: &inputs,
        compiled: &compiled,
        signing_material: &SigningMaterial::AdHoc,
        explicit_main_profile: None,
        candidate_profiles: &[],
        effective_team: "",
        min_os: "17.0",
        triple: "arm64-apple-ios17.0-simulator",
        is_debug: true,
        trusted_scripts: false,
        target_work_dir: td.path(),
        products_dir: td.path(),
        state_root: td.path(),
        app_dir: &app_dir,
        app_bundle_name: "Demo.app",
        final_bundle_id: "com.test.demo",
        bundle_state_path: &td.path().join("state.json"),
        prev_bstate: &prev_bstate,
        app_cas_ctx: &ctx,
    };

    let out = embed_app_nested_bundles(&spec, &layout, &layout.exec_path).unwrap();
    assert!(out.nested_changed);
    assert!(!app_dir.join("Frameworks/Obsolete.framework").exists());
    assert_eq!(
        fs::read(app_dir.join("Frameworks/CoreKit.framework/CoreKit")).unwrap(),
        b"fw1-macho"
    );
    assert_eq!(
        fs::read(app_dir.join("Frameworks/UIKitExt.framework/UIKitExt")).unwrap(),
        b"fw2-macho"
    );
    assert_eq!(
        fs::read(app_dir.join("PlugIns/ShareExt.appex/ShareExt")).unwrap(),
        b"ext-macho"
    );
    assert_eq!(
        fs::read(app_dir.join("PkgA_Core.bundle/data.json")).unwrap(),
        b"{\"a\":1}"
    );
    assert_eq!(
        fs::read(app_dir.join("PkgB_UI.bundle/theme.json")).unwrap(),
        b"{\"b\":2}"
    );
    assert_eq!(out.embedded_digests.len(), 5);
    assert_eq!(out.spm_bundle_dsts.len(), 2);

    // Repeat with matching prev_bstate -> zero changes!
    let prev_bstate2 = BundleIncrementalState {
        embedded_digests: out.embedded_digests.clone(),
        ..BundleIncrementalState::default()
    };
    let spec2 = AppBundleAssembleSpec {
        prev_bstate: &prev_bstate2,
        ..spec
    };
    let out2 = embed_app_nested_bundles(&spec2, &layout, &layout.exec_path).unwrap();
    assert!(!out2.nested_changed);
    assert_eq!(out2.embedded_digests, out.embedded_digests);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ext = app_dir.join("PlugIns/ShareExt.appex/ShareExt");
        fs::set_permissions(&ext, fs::Permissions::from_mode(0o644)).unwrap();
        let repaired = embed_app_nested_bundles(&spec2, &layout, &layout.exec_path).unwrap();
        assert!(repaired.nested_changed);
        assert!(super::link::linked_output_is_executable(&ext));
        assert_eq!(fs::read(ext).unwrap(), b"ext-macho");
    }
}

#[test]
fn embed_app_nested_bundles_routes_explicit_extensions_copy_files_and_cleans_stale_plugins() {
    use super::app_bundle::{
        embed_app_nested_bundles, AppBundleAssembleSpec, AppBundleLayout, CompiledMainAppObjects,
    };
    use crate::pbxproj_build::AppexEmbedSubdir;

    let td = tempfile::tempdir().unwrap();
    let app_dir = td.path().join("SampleCapture.app");
    let layout = AppBundleLayout::new(&app_dir, "SampleCapture", ApplePlatform::IosSimulator);
    layout.ensure_dirs().unwrap();

    // Pre-existing stale copy in PlugIns/ for an extension now routed to Extensions/
    let stale_plugin = app_dir.join("PlugIns/SampleCaptureExt.appex");
    fs::create_dir_all(&stale_plugin).unwrap();
    fs::write(stale_plugin.join("SampleCaptureExt"), b"stale").unwrap();

    let src_root = td.path().join("built");
    let capture_src = src_root.join("SampleCaptureExt.appex");
    let compat_src = src_root.join("CompatCapture.appex");
    let widget_src = src_root.join("ClassicWidget.appex");
    for (dir, bin, body) in [
        (
            &capture_src,
            "SampleCaptureExt",
            b"capture-macho".as_slice(),
        ),
        (&compat_src, "CompatCapture", b"compat-macho".as_slice()),
        (&widget_src, "ClassicWidget", b"widget-macho".as_slice()),
    ] {
        fs::create_dir_all(dir.join("_CodeSignature")).unwrap();
        fs::write(dir.join(bin), body).unwrap();
        fs::write(dir.join("_CodeSignature/CodeResources"), b"<plist/>").unwrap();
    }

    let mut capture_ent = Dictionary::new();
    capture_ent.insert(
        "com.apple.developer.locked-camera-capture".into(),
        plist::Value::Boolean(true),
    );

    let mk_dep =
        |name: &str, ptype: &str, src: PathBuf, ent: Option<Dictionary>| BuiltDirectTarget {
            module_name: name.to_string(),
            product_name: name.to_string(),
            bundle_id: format!("com.example.samplecapture.{}", name.to_ascii_lowercase()),
            short_version: "1.0".into(),
            product_type: ptype.to_string(),
            link_path: None,
            unstripped_macho_path: None,
            swiftmodule_dir: None,
            swiftmodule_abi_digest: None,
            swiftmodule_abi_pruned: false,
            swift_recompiled_this_build: false,
            dynamic_export_digest: None,
            is_mergeable: false,
            public_header_dirs: Vec::new(),
            compile_framework_dir: None,
            modulemap_path: None,
            framework_bundle: None,
            appex_bundle: Some(src),
            resource_bundle: None,
            bundle_digest: format!("dig-{name}"),
            explicit_entitlements: ent,
            resolved_xcframeworks: Vec::new(),
            has_cxx: false,
            pre_signed: true,
            embedded_profile_bundle_id: None,
            embedded_dynamic_spm_frameworks: Vec::new(),
            hot_entry: None,
        };

    let built_deps = BTreeMap::from([
        (
            "EXT_KIT".to_string(),
            mk_dep(
                "SampleCaptureExt",
                "com.apple.product-type.extensionkit-extension",
                capture_src,
                Some(capture_ent.clone()),
            ),
        ),
        (
            "EXT_COMPAT".to_string(),
            mk_dep(
                "CompatCapture",
                "com.apple.product-type.app-extension",
                compat_src,
                None,
            ),
        ),
        (
            "EXT_WIDGET".to_string(),
            mk_dep(
                "ClassicWidget",
                "com.apple.product-type.app-extension",
                widget_src,
                None,
            ),
        ),
    ]);

    let mut target =
        perf_test_empty_target("APP", "SampleCapture", "com.apple.product-type.application");
    target.dependency_target_ids = vec!["EXT_KIT".into(), "EXT_COMPAT".into(), "EXT_WIDGET".into()];
    // Explicit Copy Files (dstSubfolderSpec=1, dstPath="Extensions") routes even an app-extension
    // target into Extensions/, while ClassicWidget stays in PlugIns/.
    target.dep_embed_subdirs = BTreeMap::from([
        ("EXT_KIT".into(), AppexEmbedSubdir::Extensions),
        ("EXT_COMPAT".into(), AppexEmbedSubdir::Extensions),
        ("EXT_WIDGET".into(), AppexEmbedSubdir::PlugIns),
    ]);

    let proj = PbxProject {
        targets: vec![target.clone()],
        ..perf_test_empty_project(td.path())
    };
    let inputs = TargetCompileInputs {
        device_families: vec!["iphone".into()],
        dev_lang: "en".into(),
        effective_header_dirs: Vec::new(),
        dep_swiftmodules: Vec::new(),
        dep_modulemaps: Vec::new(),
        dep_framework_dirs: Vec::new(),
        has_recompiled_abi_pruned_dep: false,
        target_spm_deps: Vec::new(),
        transitive_dep_spm_deps: Vec::new(),
        appex_promoted_spm_deps: Vec::new(),
        resolved_xcframeworks: Vec::new(),
        target_macro_plugins: Vec::new(),
        extra_c_defs: Vec::new(),
        extra_cflags: Vec::new(),
        extra_cxxflags: Vec::new(),
    };
    let compiled = CompiledMainAppObjects {
        extra_generated_swift: Vec::new(),
        object_files: Vec::new(),
        const_values_files: Vec::new(),
        compiled_swift_sources: Vec::new(),
        swiftmodule_dir: None,
        swift_compile_cwd: None,
        swift_base_flags: None,
        swift_inc_dir: None,
        swift_dep_search_args: Vec::new(),
        swift_header_and_bridge_args: Vec::new(),
    };
    let opts = MacosDirectBuildOptions::new(
        td.path().to_path_buf(),
        td.path().join("work"),
        td.path().join("cas"),
    );
    let prev_bstate = BundleIncrementalState::default();
    let tc = perf_test_tc(td.path());
    let stat_cache = StatHashCache::in_memory();
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: td.path(),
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
    let spec = AppBundleAssembleSpec {
        target: &target,
        proj: &proj,
        opts: &opts,
        resolved_project_path: &opts.project_path,
        built_deps: &built_deps,
        built_watch_companions: &[],
        inputs: &inputs,
        compiled: &compiled,
        signing_material: &SigningMaterial::AdHoc,
        explicit_main_profile: None,
        candidate_profiles: &[],
        effective_team: "",
        min_os: "18.0",
        triple: "arm64-apple-ios18.0-simulator",
        is_debug: true,
        trusted_scripts: false,
        target_work_dir: td.path(),
        products_dir: td.path(),
        state_root: td.path(),
        app_dir: &app_dir,
        app_bundle_name: "SampleCapture.app",
        final_bundle_id: "com.example.samplecapture",
        bundle_state_path: &td.path().join("state.json"),
        prev_bstate: &prev_bstate,
        app_cas_ctx: &ctx,
    };

    let out = embed_app_nested_bundles(&spec, &layout, &layout.exec_path).unwrap();
    assert!(out.nested_changed);
    assert!(out.all_appex_presigned);
    assert!(
        !stale_plugin.exists(),
        "stale PlugIns/SampleCaptureExt.appex must be pruned when embedded in Extensions/"
    );
    assert_eq!(
        fs::read(app_dir.join("Extensions/SampleCaptureExt.appex/SampleCaptureExt")).unwrap(),
        b"capture-macho"
    );
    assert_eq!(
        fs::read(app_dir.join("Extensions/CompatCapture.appex/CompatCapture")).unwrap(),
        b"compat-macho"
    );
    assert_eq!(
        fs::read(app_dir.join("PlugIns/ClassicWidget.appex/ClassicWidget")).unwrap(),
        b"widget-macho"
    );
    assert_eq!(
        out.embedded_digests
            .get("Extensions/SampleCaptureExt.appex")
            .map(String::as_str),
        Some("dig-SampleCaptureExt")
    );
    assert_eq!(
        out.embedded_digests
            .get("Extensions/CompatCapture.appex")
            .map(String::as_str),
        Some("dig-CompatCapture")
    );
    assert_eq!(
        out.embedded_digests
            .get("PlugIns/ClassicWidget.appex")
            .map(String::as_str),
        Some("dig-ClassicWidget")
    );
    assert_eq!(
        out.ent_map
            .get(&app_dir.join("Extensions/SampleCaptureExt.appex")),
        Some(&capture_ent)
    );
    assert!(out
        .presigned_appex_paths
        .contains(&app_dir.join("Extensions/SampleCaptureExt.appex")));
    assert!(out
        .presigned_appex_paths
        .contains(&app_dir.join("PlugIns/ClassicWidget.appex")));
}

fn perf_test_empty_target(id: &str, name: &str, ptype: &str) -> ResolvedPbxTarget {
    ResolvedPbxTarget {
        id: id.into(),
        name: name.into(),
        product_name: name.into(),
        module_name: name.into(),
        product_type: ptype.into(),
        bundle_id: format!("com.test.{}", name.to_ascii_lowercase()),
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
        build_settings: BTreeMap::new(),
        settings_diagnostics: Vec::new(),
    }
}

fn perf_test_empty_project(root: &Path) -> PbxProject {
    PbxProject {
        pbxproj_path: root.join("Demo.xcodeproj/project.pbxproj"),
        source_root: root.to_path_buf(),
        local_spm_packages: Vec::new(),
        remote_spm_packages: Vec::new(),
        targets: Vec::new(),
        unsupported_inputs: Vec::new(),
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        cocoapods_pods_root: None,
        available_configurations: vec!["Debug".into()],
        test_target_ids: BTreeMap::new(),
    }
}

#[test]
fn embed_conflicts_with_target_resources_catches_prev_bstate_pruning_and_flat_nested_dirs() {
    use super::app_bundle::{
        embed_conflicts_with_target_resources, AppBundleAssembleSpec, AppBundleLayout,
        CompiledMainAppObjects,
    };
    use crate::pbxproj_build::PbxResourceItem;
    use xcloom_sign::SigningMaterial;

    let td = tempfile::tempdir().unwrap();
    let app_dir = td.path().join("Demo.app");
    fs::create_dir_all(&app_dir).unwrap();
    let res_src_dir = td.path().join("Resources");
    fs::create_dir_all(&res_src_dir).unwrap();

    let proj = perf_test_empty_project(td.path());
    let built_deps: BTreeMap<String, BuiltDirectTarget> = BTreeMap::new();
    let inputs = TargetCompileInputs {
        device_families: vec!["iphone".into()],
        dev_lang: "en".into(),
        effective_header_dirs: Vec::new(),
        dep_swiftmodules: Vec::new(),
        dep_modulemaps: Vec::new(),
        dep_framework_dirs: Vec::new(),
        has_recompiled_abi_pruned_dep: false,
        target_spm_deps: Vec::new(),
        transitive_dep_spm_deps: Vec::new(),
        appex_promoted_spm_deps: Vec::new(),
        resolved_xcframeworks: Vec::new(),
        target_macro_plugins: Vec::new(),
        extra_c_defs: Vec::new(),
        extra_cflags: Vec::new(),
        extra_cxxflags: Vec::new(),
    };
    let compiled = CompiledMainAppObjects {
        extra_generated_swift: Vec::new(),
        object_files: Vec::new(),
        const_values_files: Vec::new(),
        compiled_swift_sources: Vec::new(),
        swiftmodule_dir: None,
        swift_compile_cwd: None,
        swift_base_flags: None,
        swift_inc_dir: None,
        swift_dep_search_args: Vec::new(),
        swift_header_and_bridge_args: Vec::new(),
    };
    let opts = MacosDirectBuildOptions::new(
        td.path().to_path_buf(),
        td.path().join("work"),
        td.path().join("cas"),
    );
    let tc = perf_test_tc(td.path());
    let stat_cache = StatHashCache::in_memory();
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: td.path(),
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
    let ios_layout = AppBundleLayout::new(&app_dir, "Demo", ApplePlatform::IosSimulator);
    let macos_layout = AppBundleLayout::new(&app_dir, "Demo", ApplePlatform::MacOs);

    // 1. Bundle moved from `prev_bstate.embedded_digests` into `target.resources` (BundleFile):
    //    must report conflict on BOTH flat iOS and deep macOS layouts so pruning cannot race copy.
    let mut target_moved =
        perf_test_empty_target("APP", "Demo", "com.apple.product-type.application");
    target_moved.resources = vec![PbxResourceItem::BundleFile(
        res_src_dir.join("Shared.bundle"),
    )];
    let prev_with_shared = BundleIncrementalState {
        embedded_digests: BTreeMap::from([("Shared.bundle".into(), "old-dig".into())]),
        ..BundleIncrementalState::default()
    };
    let spec_moved = AppBundleAssembleSpec {
        target: &target_moved,
        proj: &proj,
        opts: &opts,
        resolved_project_path: &opts.project_path,
        built_deps: &built_deps,
        built_watch_companions: &[],
        inputs: &inputs,
        compiled: &compiled,
        signing_material: &SigningMaterial::AdHoc,
        explicit_main_profile: None,
        candidate_profiles: &[],
        effective_team: "",
        min_os: "17.0",
        triple: "arm64-apple-ios17.0-simulator",
        is_debug: true,
        trusted_scripts: false,
        target_work_dir: td.path(),
        products_dir: td.path(),
        state_root: td.path(),
        app_dir: &app_dir,
        app_bundle_name: "Demo.app",
        final_bundle_id: "com.test.demo",
        bundle_state_path: &td.path().join("state.json"),
        prev_bstate: &prev_with_shared,
        app_cas_ctx: &ctx,
    };
    assert!(
        embed_conflicts_with_target_resources(&spec_moved, &ios_layout),
        "bundle moving from prev_bstate.embedded_digests to Copy Bundle Resources must serialize (iOS)"
    );
    assert!(
        embed_conflicts_with_target_resources(&spec_moved, &macos_layout),
        "bundle moving from prev_bstate.embedded_digests to Copy Bundle Resources must serialize (macOS)"
    );

    // 2. Flat-bundle top-level nested dir name ("Frameworks") in `target.resources` must conflict
    //    on flat iOS bundles (where resources_dir == app_dir) even with empty `prev_bstate`,
    //    while remaining disjoint on deep macOS bundles (`Contents/Resources/Frameworks` != `Contents/Frameworks`).
    let mut target_fw_res = target_moved.clone();
    target_fw_res.resources = vec![PbxResourceItem::BundleFile(res_src_dir.join("Frameworks"))];
    let empty_prev = BundleIncrementalState::default();
    let spec_fw = AppBundleAssembleSpec {
        target: &target_fw_res,
        prev_bstate: &empty_prev,
        ..spec_moved
    };
    assert!(
        embed_conflicts_with_target_resources(&spec_fw, &ios_layout),
        "flat bundle BundleFile named Frameworks must conflict with nested Frameworks staging"
    );
    assert!(
        !embed_conflicts_with_target_resources(&spec_fw, &macos_layout),
        "deep macOS Contents/Resources/Frameworks does not collide with Contents/Frameworks"
    );

    // 3. Disjoint resource file with unrelated prev_bstate allows concurrent staging.
    let mut target_disjoint = target_moved.clone();
    target_disjoint.resources = vec![PbxResourceItem::BundleFile(res_src_dir.join("Logo.png"))];
    let spec_disjoint = AppBundleAssembleSpec {
        target: &target_disjoint,
        prev_bstate: &prev_with_shared,
        ..spec_moved
    };
    assert!(!embed_conflicts_with_target_resources(
        &spec_disjoint,
        &ios_layout
    ));
}

#[test]
fn stat_cache_invalidated_by_cocoapods_build_rules_and_legacy_target_runners() {
    use crate::pbxproj_build::{
        PbxBuildRule, PbxLegacyTargetSpec, PbxScriptStage, PbxShellScriptPhase, PRODUCT_TYPE_LEGACY,
    };
    use std::time::{Duration, SystemTime};

    let td = tempfile::tempdir().unwrap();
    let src_root = td.path().join("repo");
    let work_dir = td.path().join("work");
    let products_dir = td.path().join("products");
    let bundle_dir = products_dir.join("Demo.app");
    fs::create_dir_all(src_root.join("Pods/PodA")).unwrap();
    fs::create_dir_all(&work_dir).unwrap();
    fs::create_dir_all(&bundle_dir).unwrap();

    let tc = perf_test_tc(td.path());
    let stat_cache = StatHashCache::in_memory();
    let hdr_cache = Mutex::new(BTreeMap::new());
    let counters = CasCounters::default();
    let ctx = DirectBuildCtx {
        tc: &tc,
        tc_domain: None,
        cache_dir: td.path(),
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
    let script_env: BTreeMap<String, String> = BTreeMap::new();

    // 3a(i): CocoaPods `[CP] Check Pods Manifest.lock` writes `all_dep_outputs` and returns Ok(false);
    // `stat_cache` MUST evict `all_dep_outputs` even though `executed == false`.
    fs::write(src_root.join("Podfile.lock"), b"PODS:\n  - PodA (1.0)\n").unwrap();
    fs::write(
        src_root.join("Pods/Manifest.lock"),
        b"PODS:\n  - PodA (1.0)\n",
    )
    .unwrap();
    let check_out = work_dir.join("Pods-check.txt");
    fs::write(&check_out, b"PENDING\n").unwrap();
    let (_, h_check_before) = stat_cache.hash_file(&check_out).unwrap();
    assert!(stat_cache
        .snapshot_paths_under(std::slice::from_ref(&check_out))
        .contains(&check_out));

    // 3a(ii): CocoaPods `[CP] Copy Pods Resources` copies a loose resource and returns Ok(true);
    // `stat_cache.clear_build_memos()` MUST demote `in_session` entries so fresh same-size
    // identical-mtime mutations are re-hashed.
    fs::write(src_root.join("Pods/PodA/info.txt"), b"pod-resource\n").unwrap();
    let cp_script = src_root.join("Pods/copy-resources.sh");
    fs::write(
        &cp_script,
        "#!/bin/sh\ninstall_resource \"$PODS_ROOT/PodA/info.txt\"\n",
    )
    .unwrap();
    let probe_cp = td.path().join("probe_cp.swift");
    fs::write(&probe_cp, b"let cp = 1001\n").unwrap();
    let probe_cp_mtime = fs::metadata(&probe_cp).unwrap().modified().unwrap();
    let (_, h_cp1) = stat_cache.hash_file(&probe_cp).unwrap();
    fs::write(&probe_cp, b"let cp = 2002\n").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&probe_cp)
        .unwrap()
        .set_modified(probe_cp_mtime)
        .unwrap();

    let cp_target = perf_test_empty_target("APP", "Demo", "com.apple.product-type.application");
    let cp_phases = vec![
        PbxShellScriptPhase {
            name: "[CP] Check Pods Manifest.lock".into(),
            shell_path: "/bin/sh".into(),
            shell_script:
                "diff \"${PODS_PODFILE_DIR_PATH}/Podfile.lock\" \"${PODS_ROOT}/Manifest.lock\"\n"
                    .into(),
            input_paths: Vec::new(),
            output_paths: vec![check_out.display().to_string()],
            input_file_list_paths: Vec::new(),
            output_file_list_paths: Vec::new(),
            stage: PbxScriptStage::PreCompile,
            based_on_dependency_analysis: true,
            run_only_for_deployment_postprocessing: false,
        },
        PbxShellScriptPhase {
            name: "[CP] Copy Pods Resources".into(),
            shell_path: "/bin/sh".into(),
            shell_script: format!("\"{}\"", cp_script.display()),
            input_paths: Vec::new(),
            output_paths: Vec::new(),
            input_file_list_paths: Vec::new(),
            output_file_list_paths: Vec::new(),
            stage: PbxScriptStage::PreCompile,
            based_on_dependency_analysis: false,
            run_only_for_deployment_postprocessing: false,
        },
    ];
    let env_cp = ScriptPhaseEnv {
        target: &cp_target,
        source_root: &src_root,
        project_path: None,
        target_work_dir: &work_dir,
        products_dir: &products_dir,
        bundle_dir: &bundle_dir,
        bundle_rel_name: "Demo.app",
        bundle_id: "com.test.demo",
        configuration: "Debug",
        is_archive: false,
        tc: &tc,
        script_env: &script_env,
    };
    let cp_summary =
        run_trusted_shell_script_phases(&cp_phases, PbxScriptStage::PreCompile, &env_cp, &ctx)
            .unwrap();
    assert!(cp_summary.any_executed);
    assert!(
        !stat_cache
            .snapshot_paths_under(std::slice::from_ref(&check_out))
            .contains(&check_out),
        "[CP] Check Pods Manifest.lock must evict its output path from StatHashCache"
    );
    let (_, h_check_after) = stat_cache.hash_file(&check_out).unwrap();
    assert_ne!(h_check_before, h_check_after);
    let (_, h_cp2) = stat_cache.hash_file(&probe_cp).unwrap();
    assert_ne!(
        h_cp1, h_cp2,
        "[CP] Copy Pods Resources execution must clear_build_memos and demote in_session entries"
    );

    // 3b: `run_custom_pbx_build_rules_cached` executes `/bin/sh -c` writing `expanded_outputs`
    //     and MUST invalidate `expanded_outputs` + call `clear_build_memos()`.
    let rule_in = src_root.join("Model.schema");
    fs::write(&rule_in, b"v2\n").unwrap();
    let rule_out = work_dir.join("derived/Model.generated.swift");
    fs::create_dir_all(rule_out.parent().unwrap()).unwrap();
    fs::write(&rule_out, b"let gen = 1001\n").unwrap();
    let aged = SystemTime::now()
        .checked_sub(Duration::from_secs(10))
        .unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&rule_out)
        .unwrap()
        .set_modified(aged)
        .unwrap();
    let ref_mtime_file = td.path().join("aged_ref");
    fs::write(&ref_mtime_file, b"r").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&ref_mtime_file)
        .unwrap()
        .set_modified(aged)
        .unwrap();
    let (_, h_rule_before) = stat_cache.hash_file(&rule_out).unwrap();

    let mut rule_target = cp_target.clone();
    rule_target.extra_build_rule_inputs = vec![rule_in];
    rule_target.build_rules = vec![PbxBuildRule {
        name: "SchemaGen".into(),
        file_type: "pattern.proxy".into(),
        file_patterns: "*.schema".into(),
        compiler_spec: "com.apple.compilers.proxy.script".into(),
        script: format!(
            "printf 'let gen = 2002\\n' > \"{out}\" && touch -r \"{refm}\" \"{out}\"",
            out = rule_out.display(),
            refm = ref_mtime_file.display()
        ),
        input_files: Vec::new(),
        output_files: vec![rule_out.display().to_string()],
        output_files_compiler_flags: Vec::new(),
        run_once_per_architecture: false,
    }];
    let env_rule = ScriptPhaseEnv {
        target: &rule_target,
        ..env_cp
    };
    let rule_res = run_custom_pbx_build_rules_cached(&env_rule, &ctx).unwrap();
    assert!(rule_res.swift_files.contains(&rule_out));
    let (_, h_rule_after) = stat_cache.hash_file(&rule_out).unwrap();
    assert_ne!(
        h_rule_before, h_rule_after,
        "run_custom_pbx_build_rules_cached must invalidate declared outputs even with identical len+mtime"
    );

    // 3c: `build_legacy_target_direct` executes external tool and MUST call `clear_build_memos()`.
    let legacy_out = src_root.join("LegacyOut.txt");
    fs::write(&legacy_out, b"val = 1001\n").unwrap();
    let legacy_ref = td.path().join("legacy_ref");
    fs::write(&legacy_ref, b"r").unwrap();
    let leg_mtime = fs::metadata(&legacy_out).unwrap().modified().unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&legacy_ref)
        .unwrap()
        .set_modified(leg_mtime)
        .unwrap();
    let (_, h_leg_before) = stat_cache.hash_file(&legacy_out).unwrap();

    let legacy_script = src_root.join("run_legacy.sh");
    fs::write(
        &legacy_script,
        format!(
            "#!/bin/sh\nprintf 'val = 2002\\n' > \"{out}\" && touch -r \"{refm}\" \"{out}\"\n",
            out = legacy_out.display(),
            refm = legacy_ref.display()
        ),
    )
    .unwrap();
    let mut legacy_target = perf_test_empty_target("LEG", "LegacyGen", PRODUCT_TYPE_LEGACY);
    legacy_target.legacy_target = Some(PbxLegacyTargetSpec {
        build_tool_path: "/bin/sh".into(),
        build_arguments_string: format!("\"{}\"", legacy_script.display()),
        build_working_directory: String::new(),
        pass_build_settings_in_environment: true,
    });
    let proj = perf_test_empty_project(&src_root);
    let mut opts =
        MacosDirectBuildOptions::new(src_root.clone(), work_dir.clone(), td.path().join("cas"));
    opts.allow_untrusted_plugins = true;
    opts.allow_run_scripts = true;
    build_legacy_target_direct(&legacy_target, &proj, &opts.project_path, &opts, &ctx).unwrap();
    let (_, h_leg_after) = stat_cache.hash_file(&legacy_out).unwrap();
    assert_ne!(
        h_leg_before, h_leg_after,
        "build_legacy_target_direct must clear_build_memos so fresh same-len+mtime mutations re-hash"
    );
}

/// Hot-patch children get their own process group only when someone can cancel them; without a
/// token they stay in the terminal's group so Ctrl-C reaches them. Both get the wall-clock limit.
#[test]
fn hot_children_use_a_process_group_only_with_a_cancel_token() {
    let plain = HotRunControl::default().limits();
    assert!(!plain.own_process_group);
    assert!(plain.cancel.is_none());
    assert_eq!(plain.parent_death_guard_after, None);
    assert_eq!(plain.timeout, Some(super::hot::HOT_CHILD_TIMEOUT));

    let live = HotRunControl {
        cancel: Some(xcloom_core::process_guard::CancelToken::new()),
        nice: 5,
        ..Default::default()
    }
    .limits();
    assert!(live.own_process_group);
    assert!(live.cancel.is_some());
    assert!(live.parent_death_guard_after.is_some());
    assert_eq!(live.timeout, Some(super::hot::HOT_CHILD_TIMEOUT));
    assert_eq!(live.nice, 5);
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn direct_ios_release_wmo_local_spm_with_resources_and_index_store_oracle() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("NightTablesOracleApp");
    let pkg_dir = repo.join("Packages/MonoCoreNightTables");
    let spm_res_dir = pkg_dir.join("Sources/MonoCoreNightTables/Resources");
    fs::create_dir_all(&spm_res_dir).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();

    fs::write(
        pkg_dir.join("Package.swift"),
        r#"// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "MonoCoreNightTables",
    platforms: [.iOS(.v17)],
    products: [
        .library(name: "MonoCoreNightTables", targets: ["MonoCoreNightTables"]),
    ],
    targets: [
        .target(
            name: "MonoCoreNightTables",
            resources: [.process("Resources")]
        ),
    ]
)
"#,
    )
    .unwrap();
    // 1 Swift file + Resources/ synthesizes `resource_bundle_accessor.swift` (2 Swift inputs in
    // Release WMO with local `index_store_path: Some(...)`).
    fs::write(
        pkg_dir.join("Sources/MonoCoreNightTables/NightTables.swift"),
        r#"import Foundation

public enum NightTables {
    public static func tablePath() -> String? {
        Bundle.module.url(forResource: "night", withExtension: "json")?.path
    }
}
"#,
    )
    .unwrap();
    fs::write(spm_res_dir.join("night.json"), r#"{"night":true}"#).unwrap();

    // 2 Swift files in the app target (no AppIntents) also exercise multi-file Release WMO in
    // `swift_compile.rs` with `index_store_path: Some(...)`.
    fs::write(
        repo.join("Sources/AppMain.swift"),
        r#"import MonoCoreNightTables

@main
struct NightAppMain {
    static func main() {
        _ = NightSupport.describe(NightTables.tablePath())
    }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("Sources/Support.swift"),
        r#"enum NightSupport {
    static func describe(_ path: String?) -> String {
        path ?? "missing"
    }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("project.yml"),
        r#"name: NightApp
packages:
  MonoCoreNightTables:
    path: Packages/MonoCoreNightTables
targets:
  NightApp:
    type: application
    platform: iOS
    deploymentTarget: "17.0"
    sources: [Sources]
    dependencies:
      - package: MonoCoreNightTables
        product: MonoCoreNightTables
    settings:
      base:
        PRODUCT_BUNDLE_IDENTIFIER: com.example.nightapp
        INFOPLIST_KEY_CFBundleDisplayName: NightApp
"#,
    )
    .unwrap();

    let cache_dir = td.path().join("cache");
    let work_dir = td.path().join("work-release");
    let mut opts = MacosDirectBuildOptions::new(&repo, &work_dir, &cache_dir);
    opts.scheme_or_target = Some("NightApp".into());
    opts.platform = ApplePlatform::IosSimulator;
    opts.configuration = "Release".into();
    opts.untrusted_pr = false;
    opts.allow_untrusted_plugins = true;

    let res = build_macos_direct(&opts)
        .unwrap_or_else(|e| panic!("direct Release WMO + local SPM resource build failed: {e:#}"));
    assert!(
        res.app_path.join("NightApp").is_file(),
        "Release build must emit linked NightApp executable inside {}",
        res.app_path.display()
    );
    assert!(
        res.app_path
            .join("MonoCoreNightTables_MonoCoreNightTables.bundle/night.json")
            .is_file(),
        "Release build must embed synthesized SPM resource bundle inside {}",
        res.app_path.display()
    );
    let units_dir = work_dir.join("Index.noindex/DataStore/v5/units");
    assert!(
        units_dir.is_dir() && fs::read_dir(&units_dir).unwrap().next().is_some(),
        "Release WMO build with local index store must emit real index units under {}",
        units_dir.display()
    );
}

#[test]
fn preflight_build_and_test_handle_multiplatform_and_incompatible_xcframeworks() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("ReaderRepo");
    let xp = repo.join("Reader.xcodeproj");
    let sp = td.path().join("SourcePackages");
    fs::create_dir_all(&xp).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(repo.join("Tests")).unwrap();
    fs::write(repo.join("Sources/App.swift"), "public struct App {}\n").unwrap();
    fs::write(
        repo.join("Tests/AppTests.swift"),
        "import XCTest\nfinal class AppTests: XCTestCase {}\n",
    )
    .unwrap();

    // Real macOS-only Sparkle.xcframework (both as pre-seeded SPM binary artifact and local copy).
    let write_macos_only_sparkle = |xcf_root: &Path| {
        let fw = xcf_root.join("macos-arm64_x86_64/Sparkle.framework/Versions/B");
        fs::create_dir_all(&fw).unwrap();
        fs::write(fw.join("Sparkle"), b"stub").unwrap();
        fs::write(
            xcf_root.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundlePackageType</key><string>XFWK</string>
<key>AvailableLibraries</key><array><dict>
  <key>BinaryPath</key><string>Sparkle.framework/Versions/B/Sparkle</string>
  <key>LibraryIdentifier</key><string>macos-arm64_x86_64</string>
  <key>LibraryPath</key><string>Sparkle.framework</string>
  <key>SupportedArchitectures</key><array><string>arm64</string><string>x86_64</string></array>
  <key>SupportedPlatform</key><string>macos</string>
</dict></array>
</dict></plist>"#,
        )
        .unwrap();
    };
    let sp_sparkle_chk = sp.join("checkouts/Sparkle");
    fs::create_dir_all(&sp_sparkle_chk).unwrap();
    fs::write(
        sp_sparkle_chk.join("Package.swift"),
        r#"// swift-tools-version: 5.3
import PackageDescription
let package = Package(
    name: "Sparkle",
    platforms: [.macOS(.v10_13)],
    products: [.library(name: "Sparkle", targets: ["Sparkle"])],
    targets: [.binaryTarget(name: "Sparkle", url: "https://example.com/Sparkle.zip", checksum: "abc")]
)
"#,
    )
    .unwrap();
    write_macos_only_sparkle(&sp.join("artifacts/sparkle/Sparkle/Sparkle.xcframework"));
    let vendor_xcf = repo.join("Vendor/Sparkle.xcframework");
    write_macos_only_sparkle(&vendor_xcf);

    // Case 1: NetNewsWire shape — macOS `Reader` (declared first, links Sparkle) and iOS `Reader-iOS`
    // both set `PRODUCT_NAME = Reader`; `Reader-iOSTests` targets `Reader-iOS`.
    let nnw_pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		ROOT = {
			isa = PBXProject;
			attributes = {
				TargetAttributes = {
					T_IOS_T = { TestTargetID = T_IOS; };
					T_MAC_T = { TestTargetID = T_MAC; };
				};
			};
			buildConfigurationList = P_CL;
			mainGroup = GRP;
			packageReferences = ( R_SP );
			targets = ( T_MAC, T_MAC_T, T_IOS, T_IOS_T );
		};
		GRP = { isa = PBXGroup; children = ( F_APP, F_TST ); sourceTree = "<group>"; };
		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/App.swift; sourceTree = "<group>"; };
		F_TST = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Tests/AppTests.swift; sourceTree = "<group>"; };
		BF_A1 = { isa = PBXBuildFile; fileRef = F_APP; };
		BF_A2 = { isa = PBXBuildFile; fileRef = F_APP; };
		BF_T1 = { isa = PBXBuildFile; fileRef = F_TST; };
		BF_T2 = { isa = PBXBuildFile; fileRef = F_TST; };
		R_SP = { isa = XCRemoteSwiftPackageReference; repositoryURL = "https://github.com/sparkle-project/Sparkle"; };
		PD_SP = { isa = XCSwiftPackageProductDependency; package = R_SP; productName = Sparkle; };
		BF_SP = { isa = PBXBuildFile; productRef = PD_SP; };
		PH_MAC_S = { isa = PBXSourcesBuildPhase; files = ( BF_A1 ); };
		PH_MAC_F = { isa = PBXFrameworksBuildPhase; files = ( BF_SP ); };
		PH_IOS_S = { isa = PBXSourcesBuildPhase; files = ( BF_A2 ); };
		PH_MACT_S = { isa = PBXSourcesBuildPhase; files = ( BF_T1 ); };
		PH_IOST_S = { isa = PBXSourcesBuildPhase; files = ( BF_T2 ); };
		DEP_MAC = { isa = PBXTargetDependency; target = T_MAC; };
		DEP_IOS = { isa = PBXTargetDependency; target = T_IOS; };
		T_MAC = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_MAC;
			buildPhases = ( PH_MAC_S, PH_MAC_F );
			dependencies = ();
			name = Reader;
			packageProductDependencies = ( PD_SP );
			productName = Reader;
			productType = "com.apple.product-type.application";
		};
		T_MAC_T = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_MACT;
			buildPhases = ( PH_MACT_S );
			dependencies = ( DEP_MAC );
			name = ReaderTests;
			productName = ReaderTests;
			productType = "com.apple.product-type.bundle.unit-test";
		};
		T_IOS = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_IOS;
			buildPhases = ( PH_IOS_S );
			dependencies = ();
			name = "Reader-iOS";
			productName = Reader;
			productType = "com.apple.product-type.application";
		};
		T_IOS_T = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_IOST;
			buildPhases = ( PH_IOST_S );
			dependencies = ( DEP_IOS );
			name = "Reader-iOSTests";
			productName = "Reader-iOSTests";
			productType = "com.apple.product-type.bundle.unit-test";
		};
		P_CFG = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.reader; GENERATE_INFOPLIST_FILE = YES; }; name = Debug; };
		P_CL = { isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; };
		CFG_MAC = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = Reader; SDKROOT = macosx; }; name = Debug; };
		CL_MAC = { isa = XCConfigurationList; buildConfigurations = ( CFG_MAC ); defaultConfigurationName = Debug; };
		CFG_MACT = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = ReaderTests; SDKROOT = macosx; TEST_HOST = "$(BUILT_PRODUCTS_DIR)/Reader.app/Contents/MacOS/Reader"; }; name = Debug; };
		CL_MACT = { isa = XCConfigurationList; buildConfigurations = ( CFG_MACT ); defaultConfigurationName = Debug; };
		CFG_IOS = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = Reader; SDKROOT = iphoneos; SUPPORTED_PLATFORMS = "iphoneos iphonesimulator"; IPHONEOS_DEPLOYMENT_TARGET = 17.0; }; name = Debug; };
		CL_IOS = { isa = XCConfigurationList; buildConfigurations = ( CFG_IOS ); defaultConfigurationName = Debug; };
		CFG_IOST = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = "Reader-iOSTests"; SDKROOT = iphoneos; SUPPORTED_PLATFORMS = "iphoneos iphonesimulator"; IPHONEOS_DEPLOYMENT_TARGET = 17.0; TEST_HOST = "$(BUILT_PRODUCTS_DIR)/Reader.app/Reader"; }; name = Debug; };
		CL_IOST = { isa = XCConfigurationList; buildConfigurations = ( CFG_IOST ); defaultConfigurationName = Debug; };
	};
	rootObject = ROOT;
}
"#;
    fs::write(xp.join("project.pbxproj"), nnw_pbx).unwrap();

    assert_eq!(
        preflight_direct_macos_test_eligibility(
            &repo,
            None,
            "Reader-iOSTests",
            ApplePlatform::IosSimulator,
            std::slice::from_ref(&sp),
            true,
            None,
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj
        },
        "iOS test target must resolve Reader-iOS host app and stay Eligible without touching macOS-only Sparkle"
    );
    assert_eq!(
        preflight_direct_macos_test_eligibility(
            &repo,
            None,
            "ReaderTests",
            ApplePlatform::MacOs,
            std::slice::from_ref(&sp),
            true,
            None,
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj
        },
        "macOS test target must resolve Reader host app and validate Sparkle's macOS slice cleanly"
    );

    // Case 2: Single multiplatform app + test target linking Vendor/Sparkle.xcframework WITH
    // `platformFilters = (macos,)` -> Eligible on both iOS Simulator and macOS.
    let write_direct_xcf_pbx = |platform_filter_attr: &str| {
        let pbx = format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {{
		ROOT = {{
			isa = PBXProject;
			buildConfigurationList = P_CL;
			mainGroup = GRP;
			targets = ( T_APP, T_TST );
		}};
		GRP = {{ isa = PBXGroup; children = ( F_APP, F_TST, F_XCF ); sourceTree = "<group>"; }};
		F_APP = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/App.swift; sourceTree = "<group>"; }};
		F_TST = {{ isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Tests/AppTests.swift; sourceTree = "<group>"; }};
		F_XCF = {{ isa = PBXFileReference; lastKnownFileType = wrapper.xcframework; path = Vendor/Sparkle.xcframework; sourceTree = "<group>"; }};
		BF_APP = {{ isa = PBXBuildFile; fileRef = F_APP; }};
		BF_TST = {{ isa = PBXBuildFile; fileRef = F_TST; }};
		BF_XCF_A = {{ isa = PBXBuildFile; fileRef = F_XCF; {platform_filter_attr} }};
		BF_XCF_T = {{ isa = PBXBuildFile; fileRef = F_XCF; {platform_filter_attr} }};
		PH_AS = {{ isa = PBXSourcesBuildPhase; files = ( BF_APP ); }};
		PH_AF = {{ isa = PBXFrameworksBuildPhase; files = ( BF_XCF_A ); }};
		PH_TS = {{ isa = PBXSourcesBuildPhase; files = ( BF_TST ); }};
		PH_TF = {{ isa = PBXFrameworksBuildPhase; files = ( BF_XCF_T ); }};
		T_APP = {{
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_AS, PH_AF );
			dependencies = ();
			name = DirectXcfApp;
			productName = DirectXcfApp;
			productType = "com.apple.product-type.application";
		}};
		T_TST = {{
			isa = PBXNativeTarget;
			buildConfigurationList = CL_TST;
			buildPhases = ( PH_TS, PH_TF );
			dependencies = ();
			name = DirectXcfTests;
			productName = DirectXcfTests;
			productType = "com.apple.product-type.bundle.unit-test";
		}};
		P_CFG = {{ isa = XCBuildConfiguration; buildSettings = {{ PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.dxcf; GENERATE_INFOPLIST_FILE = YES; IPHONEOS_DEPLOYMENT_TARGET = 17.0; }}; name = Debug; }};
		P_CL = {{ isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; }};
		CFG_APP = {{ isa = XCBuildConfiguration; buildSettings = {{ PRODUCT_NAME = DirectXcfApp; }}; name = Debug; }};
		CL_APP = {{ isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; }};
		CFG_TST = {{ isa = XCBuildConfiguration; buildSettings = {{ PRODUCT_NAME = DirectXcfTests; }}; name = Debug; }};
		CL_TST = {{ isa = XCConfigurationList; buildConfigurations = ( CFG_TST ); defaultConfigurationName = Debug; }};
	}};
	rootObject = ROOT;
}}
"#
        );
        fs::write(xp.join("project.pbxproj"), pbx).unwrap();
    };

    write_direct_xcf_pbx("platformFilters = ( macos, );");
    assert_eq!(
        preflight_direct_macos_eligibility(
            &repo,
            None,
            "DirectXcfApp",
            ApplePlatform::IosSimulator,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj
        },
        "macos-filtered direct .xcframework must be Eligible on ios-simulator build"
    );
    assert_eq!(
        preflight_direct_macos_test_eligibility(
            &repo,
            None,
            "DirectXcfTests",
            ApplePlatform::IosSimulator,
            &[],
            true,
            None,
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj
        },
        "macos-filtered direct .xcframework must be Eligible on ios-simulator test"
    );
    assert_eq!(
        preflight_direct_macos_eligibility(
            &repo,
            None,
            "DirectXcfApp",
            ApplePlatform::MacOs,
            "Debug",
            "build",
            false,
            false,
            false,
            &[],
        ),
        DirectAutoPreflight::Eligible {
            project_kind: LinuxProjectKind::XcodeProj
        },
        "macos-filtered direct .xcframework must be Eligible on macOS build"
    );

    // Case 2b: Test preflight derives target_arch from vcfg.build_settings (matching tests_build.rs).
    // With an arm64/x86_64 macOS Sparkle.xcframework, requesting ARCHS=arm64e on macOS must fail
    // closed to Fallback, whereas default host arch is Eligible.
    let mut arm64e_cfg = xcloom_core::config::XCLoomRepoConfig::default();
    arm64e_cfg
        .build_settings
        .insert("ARCHS".into(), "arm64e".into());
    match preflight_direct_macos_test_eligibility_with_specs(
        &repo,
        Some(&arm64e_cfg),
        "DirectXcfTests",
        ApplePlatform::MacOs,
        &[],
        true,
        None,
        &[],
        &std::collections::BTreeSet::new(),
        None,
        None,
    ) {
        DirectAutoPreflight::Fallback { reason } => {
            assert!(
                reason.contains("no compatible slice") && reason.contains("arm64e"),
                "test preflight must use vcfg ARCHS=arm64e for xcframework slice check: {reason}"
            );
        }
        other => {
            panic!(
                "expected test preflight Fallback for ARCHS=arm64e on arm64/x86_64 xcf, got {other:?}"
            )
        }
    }

    // Case 3: Unconditionally linked macOS-only .xcframework on iOS Simulator ->
    // BOTH build preflight and test preflight return `Fallback` (for `--engine auto`),
    // while explicit `build_macos_direct_tests` (`--engine direct`) fails closed with a clear
    // `no compatible slice` diagnostic!
    write_direct_xcf_pbx("");
    match preflight_direct_macos_eligibility(
        &repo,
        None,
        "DirectXcfApp",
        ApplePlatform::IosSimulator,
        "Debug",
        "build",
        false,
        false,
        false,
        &[],
    ) {
        DirectAutoPreflight::Fallback { reason } => {
            assert!(
                reason.contains("no compatible slice") && reason.contains("Sparkle.xcframework"),
                "build preflight fallback must explain missing slice: {reason}"
            );
        }
        other => {
            panic!("expected build preflight Fallback on incompatible xcframework, got {other:?}")
        }
    }
    match preflight_direct_macos_test_eligibility(
        &repo,
        None,
        "DirectXcfTests",
        ApplePlatform::IosSimulator,
        &[],
        true,
        None,
    ) {
        DirectAutoPreflight::Fallback { reason } => {
            assert!(
                reason.contains("no compatible slice") && reason.contains("Sparkle.xcframework"),
                "test preflight fallback must explain missing slice: {reason}"
            );
        }
        other => {
            panic!("expected test preflight Fallback on incompatible xcframework, got {other:?}")
        }
    }

    // Explicit direct-engine xcframework resolution must fail closed with the same diagnostic.
    let direct_err = crate::xcframework::resolve_xcframework_slice(
        &repo.join("Vendor/Sparkle.xcframework"),
        ApplePlatform::IosSimulator,
        "arm64",
    )
    .expect_err("explicit direct xcframework resolution must fail closed on missing slice");
    let direct_err_msg = format!("{direct_err:#}");
    assert!(
        direct_err_msg.contains("no compatible slice")
            && direct_err_msg.contains("Sparkle.xcframework"),
        "direct slice error must cite missing slice clearly, got: {direct_err_msg}"
    );
}

/// T1 oracle: verifies explicit `--engine direct` (`build_macos_direct_tests`) fails closed with
/// a clear missing-slice error when a target unconditionally links a macOS-only `.xcframework`
/// on iOS Simulator. Covered by `t1-macos-oracles` (`--features oracle-tests`).
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn direct_test_build_fails_closed_on_incompatible_xcframework_slice() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("DirectXcfOracleRepo");
    let xp = repo.join("DirectXcf.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::create_dir_all(repo.join("Tests")).unwrap();
    fs::write(repo.join("Sources/App.swift"), "public struct App {}\n").unwrap();
    fs::write(
        repo.join("Tests/AppTests.swift"),
        "import XCTest\nfinal class AppTests: XCTestCase {}\n",
    )
    .unwrap();

    let xcf_root = repo.join("Vendor/Sparkle.xcframework");
    let slice_fw = xcf_root.join("macos-arm64/Sparkle.framework");
    fs::create_dir_all(&slice_fw).unwrap();
    fs::write(slice_fw.join("Sparkle"), b"\xCF\xFA\xED\xFE").unwrap();
    fs::write(
        xcf_root.join("Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>AvailableLibraries</key>
  <array><dict>
    <key>BinaryPath</key><string>Sparkle.framework/Sparkle</string>
    <key>LibraryIdentifier</key><string>macos-arm64</string>
    <key>LibraryPath</key><string>Sparkle.framework</string>
    <key>SupportedArchitectures</key><array><string>arm64</string></array>
    <key>SupportedPlatform</key><string>macos</string>
  </dict></array>
</dict></plist>"#,
    )
    .unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {
		ROOT = { isa = PBXProject; buildConfigurationList = P_CL; mainGroup = GRP; targets = ( T_APP, T_TST ); };
		GRP = { isa = PBXGroup; children = ( F_APP, F_TST, F_XCF ); sourceTree = "<group>"; };
		F_APP = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Sources/App.swift; sourceTree = "<group>"; };
		F_TST = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Tests/AppTests.swift; sourceTree = "<group>"; };
		F_XCF = { isa = PBXFileReference; lastKnownFileType = wrapper.xcframework; path = Vendor/Sparkle.xcframework; sourceTree = "<group>"; };
		BF_APP = { isa = PBXBuildFile; fileRef = F_APP; };
		BF_TST = { isa = PBXBuildFile; fileRef = F_TST; };
		BF_XCF = { isa = PBXBuildFile; fileRef = F_XCF; };
		PH_AS = { isa = PBXSourcesBuildPhase; files = ( BF_APP ); };
		PH_TS = { isa = PBXSourcesBuildPhase; files = ( BF_TST ); };
		PH_TF = { isa = PBXFrameworksBuildPhase; files = ( BF_XCF ); };
		T_APP = { isa = PBXNativeTarget; buildConfigurationList = CL_APP; buildPhases = ( PH_AS ); dependencies = (); name = DirectXcfApp; productName = DirectXcfApp; productType = "com.apple.product-type.application"; };
		T_TST = { isa = PBXNativeTarget; buildConfigurationList = CL_TST; buildPhases = ( PH_TS, PH_TF ); dependencies = (); name = DirectXcfTests; productName = DirectXcfTests; productType = "com.apple.product-type.bundle.unit-test"; };
		P_CFG = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.dxcf; IPHONEOS_DEPLOYMENT_TARGET = 17.0; SDKROOT = iphoneos; SUPPORTED_PLATFORMS = "iphoneos iphonesimulator"; }; name = Debug; };
		P_CL = { isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; };
		CFG_APP = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = DirectXcfApp; }; name = Debug; };
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; };
		CFG_TST = { isa = XCBuildConfiguration; buildSettings = { PRODUCT_NAME = DirectXcfTests; }; name = Debug; };
		CL_TST = { isa = XCConfigurationList; buildConfigurations = ( CFG_TST ); defaultConfigurationName = Debug; };
	};
	rootObject = ROOT;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();

    let mut direct_test_opts = MacosDirectTestBuildOptions::new(
        &repo,
        td.path().join("direct-work"),
        td.path().join("direct-cache"),
    );
    direct_test_opts.platform = ApplePlatform::IosSimulator;
    direct_test_opts.scheme_or_target = Some("DirectXcfTests".into());
    let direct_err = build_macos_direct_tests(&direct_test_opts)
        .expect_err("explicit --engine direct test build must fail closed on missing slice");
    let direct_err_msg = format!("{direct_err:#}");
    assert!(
        direct_err_msg.contains("no compatible slice")
            && direct_err_msg.contains("Sparkle.xcframework"),
        "direct test build error must cite missing slice clearly, got: {direct_err_msg}"
    );
}

/// T1 oracle: compiles a Swift 6 Release iOS Simulator hosted test bundle importing a host app
/// whose bridging header `#import`s a header from a nested synchronized subfolder. Covered by
/// `t1-macos-oracles` (`--features oracle-tests`).
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn hosted_test_inherits_host_app_bridging_header_search_dirs() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("BridgedHostRepo");
    let xp = repo.join("BridgedHost.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    fs::create_dir_all(repo.join("App/UIKit Extensions")).unwrap();
    fs::create_dir_all(repo.join("Tests")).unwrap();

    fs::write(
        repo.join("App/UIKit Extensions/WidgetHelper.h"),
        "typedef struct { int value; } XcloomBridgedBox;\nstatic inline XcloomBridgedBox xcloom_make_box(void) { XcloomBridgedBox b = { 42 }; return b; }\n",
    )
    .unwrap();
    fs::write(
        repo.join("App/BridgedHost-Bridging-Header.h"),
        "#import \"WidgetHelper.h\"\n",
    )
    .unwrap();
    fs::write(
        repo.join("App/Main.swift"),
        r#"import Foundation
@main
struct AppMain {
    static func main() {}
    static func makeBox() -> XcloomBridgedBox { xcloom_make_box() }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("App/Extra.swift"),
        "struct ExtraHelper { static let tag = 1 }\n",
    )
    .unwrap();
    fs::write(
        repo.join("Tests/HostTests.swift"),
        r#"import XCTest
@testable import BridgedHost
final class HostTests: XCTestCase {
    func testAnswer() {
        XCTAssertEqual(AppMain.makeBox().value, 42)
    }
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("Tests/SecondTests.swift"),
        "import XCTest\nfinal class SecondTests: XCTestCase {}\n",
    )
    .unwrap();

    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	objectVersion = 77;
	objects = {
		ROOT = {
			isa = PBXProject;
			attributes = {
				TargetAttributes = {
					T_TST = { TestTargetID = T_APP; };
				};
			};
			buildConfigurationList = P_CL;
			mainGroup = GRP;
			targets = ( T_APP, T_TST );
		};
		GRP = { isa = PBXGroup; children = ( SYNC_APP, F_TST, F_TST2 ); sourceTree = "<group>"; };
		SYNC_APP = { isa = PBXFileSystemSynchronizedRootGroup; path = App; sourceTree = "<group>"; };
		F_TST = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Tests/HostTests.swift; sourceTree = "<group>"; };
		F_TST2 = { isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Tests/SecondTests.swift; sourceTree = "<group>"; };
		BF_TST = { isa = PBXBuildFile; fileRef = F_TST; };
		BF_TST2 = { isa = PBXBuildFile; fileRef = F_TST2; };
		PH_AS = { isa = PBXSourcesBuildPhase; files = (); };
		PH_TS = { isa = PBXSourcesBuildPhase; files = ( BF_TST, BF_TST2 ); };
		DEP_APP = { isa = PBXTargetDependency; target = T_APP; };
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ( PH_AS );
			dependencies = ();
			fileSystemSynchronizedGroups = ( SYNC_APP );
			name = BridgedHost;
			productName = BridgedHost;
			productType = "com.apple.product-type.application";
		};
		T_TST = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_TST;
			buildPhases = ( PH_TS );
			dependencies = ( DEP_APP );
			name = BridgedHostTests;
			productName = BridgedHostTests;
			productType = "com.apple.product-type.bundle.unit-test";
		};
		P_CFG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_BUNDLE_IDENTIFIER = io.xcloom.bridgedhost;
				GENERATE_INFOPLIST_FILE = YES;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SDKROOT = iphoneos;
				SUPPORTED_PLATFORMS = "iphoneos iphonesimulator";
				SWIFT_VERSION = 6.0;
			};
			name = Release;
		};
		P_CL = { isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Release; };
		CFG_APP = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = BridgedHost;
				ENABLE_TESTABILITY = YES;
				SWIFT_COMPILATION_MODE = wholemodule;
				SWIFT_OBJC_BRIDGING_HEADER = "App/BridgedHost-Bridging-Header.h";
			};
			name = Release;
		};
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Release; };
		CFG_TST = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_NAME = BridgedHostTests;
				BUNDLE_LOADER = "$(TEST_HOST)";
				TEST_HOST = "$(BUILT_PRODUCTS_DIR)/BridgedHost.app/BridgedHost";
			};
			name = Release;
		};
		CL_TST = { isa = XCConfigurationList; buildConfigurations = ( CFG_TST ); defaultConfigurationName = Release; };
	};
	rootObject = ROOT;
}
"#;
    fs::write(xp.join("project.pbxproj"), pbx).unwrap();

    let mut opts =
        MacosDirectTestBuildOptions::new(&repo, td.path().join("work"), td.path().join("cache"));
    opts.platform = ApplePlatform::IosSimulator;
    opts.configuration = "Release".into();
    opts.scheme_or_target = Some("BridgedHostTests".into());
    let built = build_macos_direct_tests(&opts).unwrap_or_else(|e| {
        panic!("hosted test importing host app with nested bridging-header include must compile: {e:#}")
    });
    assert_eq!(built.bundles.len(), 1);
    assert!(built.bundles[0].xctest_executable_path.is_file());
}

#[test]
fn resolve_direct_signing_plan_adhoc_inspect_skips_profile_search_dirs_and_explicit_profile() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let xp = repo.join("Demo.xcodeproj");
    fs::create_dir_all(&xp).unwrap();
    let pbx = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {};
	objectVersion = 56;
	objects = {
		ROOT = {
			isa = PBXProject;
			buildConfigurationList = P_CL;
			mainGroup = G_MAIN;
			targets = ( T_APP );
		};
		G_MAIN = { isa = PBXGroup; children = (); sourceTree = "<group>"; };
		T_APP = {
			isa = PBXNativeTarget;
			buildConfigurationList = CL_APP;
			buildPhases = ();
			dependencies = ();
			name = Demo;
			productName = Demo;
			productType = "com.apple.product-type.application";
		};
		P_CFG = {
			isa = XCBuildConfiguration;
			buildSettings = {
				PRODUCT_BUNDLE_IDENTIFIER = com.example.demo;
				IPHONEOS_DEPLOYMENT_TARGET = 17.0;
				SDKROOT = iphoneos;
			};
			name = Debug;
		};
		P_CL = { isa = XCConfigurationList; buildConfigurations = ( P_CFG ); defaultConfigurationName = Debug; };
		CFG_APP = {
			isa = XCBuildConfiguration;
			buildSettings = { PRODUCT_NAME = Demo; };
			name = Debug;
		};
		CL_APP = { isa = XCConfigurationList; buildConfigurations = ( CFG_APP ); defaultConfigurationName = Debug; };
	};
	rootObject = ROOT;
}
"#;
    let pbx_path = xp.join("project.pbxproj");
    fs::write(&pbx_path, pbx).unwrap();
    let proj = crate::pbxproj_build::PbxProject::parse_xcodeproj(&pbx_path, "Debug").unwrap();
    let app_target = &proj.targets[0];

    let search_dir = td.path().join("host-profiles");
    fs::create_dir_all(&search_dir).unwrap();
    let host_prof = search_dir.join("host.mobileprovision");
    write_test_mobileprovision_cms(&host_prof, "TESTTEAM99", "com.example.demo", true, &[]);
    let explicit_prof = td.path().join("explicit.mobileprovision");
    write_test_mobileprovision_cms(&explicit_prof, "TESTTEAM99", "com.example.demo", true, &[]);

    let mut opts =
        MacosDirectBuildOptions::new(&repo, td.path().join("work"), td.path().join("cas"));
    opts.platform = ApplePlatform::Ios;
    opts.team_id = "TESTTEAM99".into();
    opts.profile_path = Some(explicit_prof);
    opts.profile_search_dirs = vec![search_dir];
    opts.adhoc_inspect = true;
    opts.code_sign = true;

    let plan =
        super::signing::resolve_direct_signing_plan(&opts, app_target, &[app_target], &[], &proj)
            .expect("adhoc_inspect signing plan must succeed");
    assert!(
        plan.candidate_profiles.is_empty(),
        "adhoc_inspect must not scan profile_search_dirs"
    );
    assert!(
        plan.explicit_main_profile.is_none(),
        "adhoc_inspect must not attach an explicit provisioning profile"
    );

    // Control: non-adhoc_inspect with `code_sign: false` preserves profile discovery.
    opts.adhoc_inspect = false;
    opts.code_sign = false;
    let plan_no_sign =
        super::signing::resolve_direct_signing_plan(&opts, app_target, &[app_target], &[], &proj)
            .expect("code_sign=false signing plan must succeed");
    assert_eq!(plan_no_sign.candidate_profiles.len(), 2);
    assert!(plan_no_sign.explicit_main_profile.is_some());
}

#[cfg(unix)]
#[test]
fn linked_outputs_must_be_executable_and_independent_of_aliases() {
    use super::link::linked_output_is_executable;
    use std::os::unix::fs::{symlink, PermissionsExt};
    let root = tempfile::tempdir().unwrap();
    let binary = root.path().join("Example");
    fs::write(&binary, b"linked output").unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(linked_output_is_executable(&binary));
    let before = dir_tree_stat_signature_excluding(root.path(), &[]);
    for mode in [0o644, 0o655] {
        fs::set_permissions(&binary, fs::Permissions::from_mode(mode)).unwrap();
        assert!(!linked_output_is_executable(&binary));
        assert_ne!(dir_tree_stat_signature_excluding(root.path(), &[]), before);
    }
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
    let alias = root.path().join("alias");
    symlink(&binary, &alias).unwrap();
    assert!(!linked_output_is_executable(&alias));
    fs::write(&binary, []).unwrap();
    assert!(!linked_output_is_executable(&binary));
}
