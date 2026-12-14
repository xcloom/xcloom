use super::*;
use crate::direct_macos::link::BuiltDirectTarget;
use crate::direct_macos::spm_build::{BuiltDirectSpmTarget, CompiledSpmGraphOut};
use sha2::{Digest, Sha256};

#[test]
fn direct_hot_target_entry_hot_ready_defaults_false_for_legacy_json() {
    let legacy_json = r#"{
        "target_name": "App",
        "module_name": "App",
        "triple": "arm64-apple-ios18.0-simulator",
        "platform": "ios-simulator",
        "min_os": "18.0",
        "is_appex": false,
        "swift_files_rel": [],
        "extra_generated_swift": [],
        "base_flags": [],
        "header_dirs": [],
        "bridging_header": null,
        "dep_swiftmodule_dirs": [],
        "dep_modulemaps": [],
        "app_bundle_path": "/tmp/App.app",
        "executable_path": "/tmp/App.app/App"
    }"#;
    let parsed: DirectHotTargetEntry = serde_json::from_str(legacy_json).unwrap();
    assert!(!parsed.hot_ready);
}

#[test]
fn direct_hot_target_entry_ignores_retired_lexical_layout_fields_on_load() {
    let legacy_v2_json = r#"{
        "target_name": "App",
        "module_name": "App",
        "triple": "arm64-apple-ios18.0-simulator",
        "platform": "ios-simulator",
        "min_os": "18.0",
        "is_appex": false,
        "swift_files_rel": ["Sources/Card.swift"],
        "extra_generated_swift": [],
        "base_flags": [],
        "header_dirs": [],
        "bridging_header": null,
        "dep_swiftmodule_dirs": [],
        "dep_modulemaps": [],
        "app_bundle_path": "/tmp/App.app",
        "executable_path": "/tmp/App.app/App",
        "stored_props_by_file": {"Sources/Card.swift": {"Card": ["let a: Int"]}},
        "layout_version": 4
    }"#;
    let parsed: DirectHotTargetEntry = serde_json::from_str(legacy_v2_json).unwrap();
    assert_eq!(parsed.target_name, "App");
    assert_eq!(parsed.swift_files_rel, vec!["Sources/Card.swift"]);
}

#[test]
fn hot_index_additions_record_new_files_and_remain_idempotent() {
    let mut hashes = BTreeMap::new();
    hashes.insert("A.swift".to_string(), "h0".to_string());
    let mut index = DirectHotIndex {
        targets: vec![DirectHotTargetEntry {
            target_name: "App".into(),
            platform: "ios-simulator".into(),
            swift_files_rel: vec!["A.swift".into()],
            dir_swift_snapshot_rel: vec!["A.swift".into()],
            file_hashes: hashes,
            ..Default::default()
        }],
        ..Default::default()
    };
    let add = HotIndexAddition {
        target_name: "App".into(),
        platform: "ios-simulator".into(),
        rel: "B.swift".into(),
        hash: "h1".into(),
        abi_overlay: None,
    };
    assert!(apply_index_additions(
        &mut index,
        std::slice::from_ref(&add)
    ));
    let t = &index.targets[0];
    assert_eq!(t.file_hashes["A.swift"], "h0");
    assert_eq!(t.file_hashes["B.swift"], "h1");
    assert_eq!(t.swift_files_rel, vec!["A.swift", "B.swift"]);
    assert_eq!(t.dir_swift_snapshot_rel, vec!["A.swift", "B.swift"]);
    assert!(
        !apply_index_additions(&mut index, &[add]),
        "applying the same file addition twice must be a no-op"
    );
}

#[test]
fn hot_index_addition_deserializes_legacy_json_ignoring_retired_fields() {
    let old: HotIndexAddition = serde_json::from_str(
        r#"{"target_name":"App","platform":"ios-simulator","rel":"B.swift","hash":"h","stored_props":{},"types_only":false}"#,
    )
    .unwrap();
    assert_eq!(old.target_name, "App");
    assert_eq!(old.rel, "B.swift");
    assert_eq!(old.hash, "h");
}

/// Writes a one-file hot index for `before`, then edits the file to `after`.
fn index_with_edit(
    before: &str,
    after: &str,
    testable: bool,
    app_bundle_path: PathBuf,
    executable_path: PathBuf,
) -> (tempfile::TempDir, DirectHotPatchOptions) {
    let td = tempfile::tempdir().unwrap();
    let src_root = td.path().join("repo");
    let work_dir = td.path().join("work");
    fs::create_dir_all(src_root.join("Sources")).unwrap();
    fs::create_dir_all(&work_dir).unwrap();
    let rel = "Sources/File.swift".to_string();
    let abs = src_root.join(&rel);
    fs::write(&abs, before).unwrap();
    let mut file_hashes = BTreeMap::new();
    file_hashes.insert(rel.clone(), hex::encode(Sha256::digest(before.as_bytes())));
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
            enable_testability: testable,
            swift_files_rel: vec![rel.clone()],
            file_hashes,
            app_bundle_path,
            executable_path,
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
    let opts = DirectHotPatchOptions {
        run: Default::default(),
        work_dir,
        file_path: PathBuf::new(),
        scheme_or_target: None,
        platform: None,
        out_dylib: None,
        developer_dir: None,
        team_id: String::new(),
        signing_material: SigningMaterial::AdHoc,
    };
    (td, opts)
}

#[test]
fn build_direct_hot_dylib_fails_closed_when_untestable_target_is_edited() {
    let before = "struct Card { let title: String }\n";
    let (_td, opts) = index_with_edit(
        before,
        "struct Card { let title: String }\nstruct Badge { let text: String }\n",
        false,
        PathBuf::new(),
        PathBuf::new(),
    );
    let res = build_direct_hot_dylib(&opts).expect("structured result, not an error");
    assert!(res.requires_full_rebuild);
    let reason = res.rebuild_reason.unwrap_or_default();
    assert!(reason.starts_with("XCLOOM-HOT-TESTABILITY"), "{reason}");
}

#[test]
fn build_direct_hot_dylib_fails_closed_when_no_baseline_binary_is_recorded() {
    let before = "struct Card { let title: String }\n";
    let (_td, opts) = index_with_edit(
        before,
        "struct Card { let title: String; var n: Int }\n",
        true,
        PathBuf::new(),
        PathBuf::new(),
    );
    let res = build_direct_hot_dylib(&opts).expect("structured fail-closed rebuild");
    assert!(res.requires_full_rebuild);
    let reason = res.rebuild_reason.unwrap_or_default();
    assert!(
        reason.contains("XCLOOM-HOT-ABI-CHANGED") && reason.contains("no baseline code image"),
        "{reason}"
    );
}

#[test]
fn build_direct_hot_dylib_fails_closed_when_recorded_baseline_binary_is_missing() {
    let before = "struct Card { let title: String }\n";
    let (_td, opts) = index_with_edit(
        before,
        "struct Card { let title: String; func f() -> Int { 2 } }\n",
        true,
        PathBuf::from("/nonexistent/Demo.app"),
        PathBuf::from("/nonexistent/Demo.app/Demo"),
    );
    let res = build_direct_hot_dylib(&opts).expect("structured fail-closed rebuild");
    assert!(res.requires_full_rebuild);
    let reason = res.rebuild_reason.unwrap_or_default();
    assert!(
        reason.contains("XCLOOM-HOT-ABI-CHANGED") && reason.contains("could not be resolved"),
        "{reason}"
    );
}

#[test]
fn build_direct_hot_dylib_fails_closed_when_indexed_file_is_deleted() {
    let before = "struct Card { let title: String }\n";
    let (td, opts) = index_with_edit(before, before, true, PathBuf::new(), PathBuf::new());
    fs::remove_file(td.path().join("repo/Sources/File.swift")).unwrap();
    let res = build_direct_hot_dylib(&opts).expect("structured rebuild on deleted file");
    assert!(res.requires_full_rebuild);
    let reason = res.rebuild_reason.unwrap_or_default();
    assert!(reason.contains("deleted from target"), "{reason}");
}

#[test]
fn a_build_stamps_an_unchanged_hot_index_with_the_current_time() {
    let td = tempfile::tempdir().unwrap();
    let path = td.path().join("hot-index.json");
    let idx = DirectHotIndex::default();
    save_hot_index_for_build(&path, &idx).unwrap();
    let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(old)
        .unwrap();
    // A patch-time save of the same index leaves it alone; a build stamps it.
    save_hot_index_if_changed(&path, &idx).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), old);
    save_hot_index_for_build(&path, &idx).unwrap();
    assert!(fs::metadata(&path).unwrap().modified().unwrap() > old);
}

#[test]
fn append_hot_patch_mode_flags_matches_baseline_implicit_dynamic_abi() {
    use crate::direct_macos::action_plan::lower_swiftc_args_to_frontend_args;
    use crate::direct_macos::hot::append_hot_patch_mode_flags;

    // 1. Non-hot-ready baseline (no `-enable-implicit-dynamic` in `base_flags`):
    //    adds `-enable-private-imports` without injecting `-enable-implicit-dynamic`.
    let mut plain = lower_swiftc_args_to_frontend_args(&["-module-name".into(), "MyFw".into()]);
    append_hot_patch_mode_flags(&mut plain);
    assert_eq!(
        plain
            .iter()
            .filter(|f| f.as_str() == "-enable-private-imports")
            .count(),
        1
    );
    assert!(
        !plain.iter().any(|f| f == "-enable-implicit-dynamic"),
        "non-hot-ready baseline must not inject -enable-implicit-dynamic: {plain:?}"
    );

    // 2. Hot-ready baseline with `-Xfrontend -enable-implicit-dynamic`:
    //    unwrapping driver flags and appending mode flags preserves `-enable-implicit-dynamic`
    //    exactly once and adds `-enable-private-imports` once.
    let mut ready = lower_swiftc_args_to_frontend_args(&[
        "-module-name".into(),
        "MyFw".into(),
        "-Xfrontend".into(),
        "-enable-implicit-dynamic".into(),
    ]);
    append_hot_patch_mode_flags(&mut ready);
    assert_eq!(
        ready
            .iter()
            .filter(|f| f.as_str() == "-enable-implicit-dynamic")
            .count(),
        1,
        "must preserve exactly one -enable-implicit-dynamic: {ready:?}"
    );
    assert_eq!(
        ready
            .iter()
            .filter(|f| f.as_str() == "-enable-private-imports")
            .count(),
        1
    );

    // 3. Existing `-enable-private-imports` and `-enable-implicit-dynamic` are not duplicated.
    let mut existing = vec![
        "-enable-private-imports".to_string(),
        "-enable-implicit-dynamic".to_string(),
    ];
    append_hot_patch_mode_flags(&mut existing);
    assert_eq!(
        existing,
        vec![
            "-enable-private-imports".to_string(),
            "-enable-implicit-dynamic".to_string(),
        ]
    );
}

#[test]
fn collect_non_hot_ready_targets_reports_only_non_ready_dirty_targets() {
    use crate::direct_macos::hot::collect_non_hot_ready_targets;

    let app = DirectHotTargetEntry {
        target_name: "MixedFwApp".into(),
        hot_ready: true,
        ..DirectHotTargetEntry::default()
    };
    let fw = DirectHotTargetEntry {
        target_name: "MyFw".into(),
        hot_ready: false,
        ..DirectHotTargetEntry::default()
    };
    let core = DirectHotTargetEntry {
        target_name: "CoreKit".into(),
        hot_ready: false,
        ..DirectHotTargetEntry::default()
    };

    let mixed_one = collect_non_hot_ready_targets([&app, &fw]);
    assert_eq!(mixed_one, vec!["MyFw".to_string()]);
    assert!(!mixed_one.is_empty());

    let mixed_two = collect_non_hot_ready_targets([&fw, &app, &core, &fw]);
    assert_eq!(mixed_two, vec!["CoreKit".to_string(), "MyFw".to_string()]);

    let all_ready = collect_non_hot_ready_targets([&app]);
    assert!(all_ready.is_empty());
}

#[test]
fn build_direct_hot_dylib_fails_closed_on_unsupported_schema_version() {
    for bad_ver in [0u32, 5u32, 99u32] {
        let before = "struct Card { let title: String }\n";
        let (td, opts) = index_with_edit(
            before,
            "struct Card { let title: String }\n",
            true,
            PathBuf::new(),
            PathBuf::new(),
        );
        let idx_path = opts.work_dir.join("hot-index.json");
        let mut idx: DirectHotIndex =
            serde_json::from_str(&fs::read_to_string(&idx_path).unwrap()).unwrap();
        idx.version = bad_ver;
        fs::write(&idx_path, serde_json::to_string_pretty(&idx).unwrap()).unwrap();

        let res = build_direct_hot_dylib(&opts).expect("structured schema failure");
        assert!(res.requires_full_rebuild, "version {bad_ver}");
        let reason = res.rebuild_reason.unwrap_or_default();
        assert!(
            reason.contains("XCLOOM-HOT-SCHEMA"),
            "version {bad_ver}: {reason}"
        );
        drop(td);
    }
}

#[test]
fn static_and_spm_host_attribution_follows_link_graph_and_preserves_target_sort_order() {
    use crate::pbxproj_build::{PbxProject, PbxSwiftPackageProductDep, ResolvedPbxTarget};
    use crate::spm_graph::FullSpmGraph;

    // Graph:
    //   App (application) -> DynamicFw (dynamic framework) -> StaticLib (library.static)
    //                                                      -> StaticFw  (framework + framework_bundle=None)
    //                                                      -> SpmInFw   (local SPM product)
    //   App -> SpmInApp (local SPM product)
    let make_pbx = |id: &str,
                    name: &str,
                    product_type: &str,
                    deps: Vec<&str>,
                    spm_prods: Vec<&str>|
     -> ResolvedPbxTarget {
        ResolvedPbxTarget {
            id: id.into(),
            name: name.into(),
            product_name: name.into(),
            module_name: name.into(),
            bundle_id: format!("com.example.{name}"),
            product_type: product_type.into(),
            deployment_target: "17.0".into(),
            explicit_deployment_target: None,
            marketing_version: "1.0".into(),
            current_project_version: "1".into(),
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
            build_settings: BTreeMap::new(),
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
            dependency_target_ids: deps.into_iter().map(Into::into).collect(),
            dep_embed_subdirs: BTreeMap::new(),
            dep_keep_headers: Vec::new(),
            swift_package_products: spm_prods
                .into_iter()
                .map(|p| PbxSwiftPackageProductDep {
                    product_name: p.into(),
                    package_dir: None,
                    remote_url: None,
                    package_identity: None,
                })
                .collect(),
            embedded_spm_products: Vec::new(),
            embedded_xcframeworks: Vec::new(),
            shell_script_phases: Vec::new(),
            settings_diagnostics: Vec::new(),
        }
    };

    let app_t = make_pbx(
        "APP",
        "App",
        "com.apple.product-type.application",
        vec!["DYNFW"],
        vec!["SpmInApp"],
    );
    let dyn_fw_t = make_pbx(
        "DYNFW",
        "DynamicFw",
        "com.apple.product-type.framework",
        vec!["STATLIB", "STATFW"],
        vec!["SpmInFw"],
    );
    let stat_lib_t = make_pbx(
        "STATLIB",
        "StaticLib",
        "com.apple.product-type.library.static",
        vec![],
        vec![],
    );
    let mut stat_fw_t = make_pbx(
        "STATFW",
        "StaticFw",
        "com.apple.product-type.framework",
        vec![],
        vec![],
    );
    stat_fw_t
        .build_settings
        .insert("MACH_O_TYPE".into(), "staticlib".into());

    let proj = PbxProject {
        pbxproj_path: PathBuf::from("/repo/Demo.xcodeproj/project.pbxproj"),
        source_root: PathBuf::from("/repo"),
        local_spm_packages: Vec::new(),
        remote_spm_packages: Vec::new(),
        targets: vec![app_t.clone(), dyn_fw_t, stat_lib_t, stat_fw_t],
        unsupported_inputs: Vec::new(),
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        cocoapods_pods_root: None,
        available_configurations: vec!["Debug".into()],
        test_target_ids: BTreeMap::new(),
    };

    let make_built = |name: &str,
                      product_type: &str,
                      link_path: &str,
                      fw_bundle: Option<&str>|
     -> BuiltDirectTarget {
        BuiltDirectTarget {
            module_name: name.into(),
            product_name: name.into(),
            bundle_id: format!("com.example.{name}"),
            short_version: "1.0".into(),
            product_type: product_type.into(),
            link_path: Some(PathBuf::from(link_path)),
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
            framework_bundle: fw_bundle.map(PathBuf::from),
            appex_bundle: None,
            resource_bundle: None,
            bundle_digest: String::new(),
            explicit_entitlements: None,
            resolved_xcframeworks: Vec::new(),
            has_cxx: false,
            pre_signed: false,
            embedded_profile_bundle_id: None,
            embedded_dynamic_spm_frameworks: Vec::new(),
            hot_entry: None,
        }
    };

    let mut built_deps = BTreeMap::new();
    built_deps.insert(
        "DYNFW".into(),
        make_built(
            "DynamicFw",
            "com.apple.product-type.framework",
            "/build/DynamicFw.framework/DynamicFw",
            Some("/build/DynamicFw.framework"),
        ),
    );
    built_deps.insert(
        "STATLIB".into(),
        make_built(
            "StaticLib",
            "com.apple.product-type.library.static",
            "/build/libStaticLib.a",
            None,
        ),
    );
    // Static framework has product_type = framework and framework_bundle = None, and NO `.a` extension!
    built_deps.insert(
        "STATFW".into(),
        make_built(
            "StaticFw",
            "com.apple.product-type.framework",
            "/build/StaticFw.staticlib",
            None,
        ),
    );

    let mut graph = FullSpmGraph::default();
    graph
        .products_by_name
        .insert("SpmInApp".into(), vec!["pkgapp::SpmInApp".into()]);
    graph
        .products_by_name
        .insert("SpmInFw".into(), vec!["pkgfw::SpmInFw".into()]);

    let make_spm_art = |key: &str, module_name: &str| BuiltDirectSpmTarget {
        key: key.into(),
        module_name: module_name.into(),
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
        hot_entry: None,
        dynamic_framework_bundle: None,
        dynamic_framework_product_name: None,
        dynamic_framework_digest: None,
        dynamic_framework_transitive_only: false,
        dynamic_framework_is_promoted: false,
        compile_framework_dir: None,
    };
    let mut spm_compiled = CompiledSpmGraphOut {
        graph,
        ..Default::default()
    };
    spm_compiled.built_targets.insert(
        "pkgapp::SpmInApp".into(),
        make_spm_art("pkgapp::SpmInApp", "SpmInApp"),
    );
    spm_compiled.built_targets.insert(
        "pkgfw::SpmInFw".into(),
        make_spm_art("pkgfw::SpmInFw", "SpmInFw"),
    );

    let app_host = BaselineHostImage {
        app_bundle_path: PathBuf::from("/build/App.app"),
        executable_path: PathBuf::from("/build/App.app/App"),
    };
    let fw_host = BaselineHostImage {
        app_bundle_path: PathBuf::from("/build/DynamicFw.framework"),
        executable_path: PathBuf::from("/build/DynamicFw.framework/DynamicFw"),
    };

    let (static_hosts, spm_hosts) = compute_static_and_spm_host_images(
        Some((&proj, &app_t)),
        &built_deps,
        &spm_compiled,
        &app_host,
    );

    // Both StaticLib and StaticFw are linked ONLY by DynamicFw (NOT App!).
    assert_eq!(static_hosts.get("STATLIB"), Some(&vec![fw_host.clone()]));
    assert_eq!(static_hosts.get("STATFW"), Some(&vec![fw_host.clone()]));
    // SpmInFw is attributed ONLY to DynamicFw; SpmInApp is attributed ONLY to App.
    assert_eq!(spm_hosts.get("pkgfw::SpmInFw"), Some(&vec![fw_host]));
    assert_eq!(spm_hosts.get("pkgapp::SpmInApp"), Some(&vec![app_host]));

    // Explicit target-kind compile rank: LocalSpm < StaticLibrary < DynamicFramework < AppExtension < Application.
    assert!(HotTargetKind::LocalSpm.compile_rank() < HotTargetKind::StaticLibrary.compile_rank());
    assert!(
        HotTargetKind::StaticLibrary.compile_rank()
            < HotTargetKind::DynamicFramework.compile_rank()
    );
    assert!(
        HotTargetKind::DynamicFramework.compile_rank() < HotTargetKind::AppExtension.compile_rank()
    );
    assert!(HotTargetKind::AppExtension.compile_rank() < HotTargetKind::Application.compile_rank());
}

#[test]
fn accepted_patch_abi_overlay_commits_via_apply_index_additions_and_roundtrips_json() {
    use crate::direct_macos::hot_layout_binary::{
        AcceptedPatchAbiOverlay, DescriptorKind, SwiftFieldRecordAbi, SwiftTypeAbi,
    };

    let mut overlay = AcceptedPatchAbiOverlay::default();
    overlay.types.insert(
        "_$s4Demo7CounterC".into(),
        SwiftTypeAbi {
            mangled_base: "_$s4Demo7CounterC".into(),
            descriptor_kind: DescriptorKind::Nominal,
            field_kind: Some(1),
            superclass: None,
            fields: Some(vec![SwiftFieldRecordAbi {
                name: "n".into(),
                flags: 2,
                mangled_type: "Si".into(),
            }]),
            has_field_descriptor: true,
            reflection_names_present: true,
            ordered_tq_methods: Vec::new(),
            generic_header: None,
            generic_params: Vec::new(),
            generic_requirements: Vec::new(),
            conformances: BTreeSet::new(),
            protocol_flags: None,
            protocol_req_counts: None,
            associated_type_names: None,
            protocol_requirement_flags: Vec::new(),
        },
    );

    let mut index = DirectHotIndex {
        version: 3,
        targets: vec![DirectHotTargetEntry {
            target_name: "Demo".into(),
            platform: "ios-simulator".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let add = HotIndexAddition {
        target_name: "Demo".into(),
        platform: "ios-simulator".into(),
        rel: String::new(),
        hash: String::new(),
        abi_overlay: Some(overlay.clone()),
    };
    assert!(apply_index_additions(
        &mut index,
        std::slice::from_ref(&add)
    ));
    assert_eq!(index.targets[0].accepted_abi_overlay, overlay);
    // Idempotent second apply.
    assert!(!apply_index_additions(&mut index, &[add]));

    let raw = serde_json::to_string(&index).unwrap();
    let rt: DirectHotIndex = serde_json::from_str(&raw).unwrap();
    assert_eq!(rt.targets[0].accepted_abi_overlay, overlay);
}

#[test]
fn save_hot_index_if_changed_fails_closed_when_rename_blocked_by_directory() {
    let td = tempfile::tempdir().unwrap();
    let blocked_path = td.path().join("hot-index.json");
    fs::create_dir_all(&blocked_path).unwrap();
    let idx = DirectHotIndex {
        version: HOT_INDEX_SCHEMA_VERSION,
        ..Default::default()
    };
    let err = save_hot_index_if_changed(&blocked_path, &idx)
        .expect_err("directory at hot-index.json must make save_hot_index_if_changed fail closed");
    assert!(
        err.to_string().contains("renaming temporary hot index"),
        "expected rename context error, got: {err:#}"
    );
    // Temporary staging file must be unlinked on rename error.
    let leftover_tmps: Vec<_> = fs::read_dir(td.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "stray temp files left behind: {leftover_tmps:?}"
    );
}
