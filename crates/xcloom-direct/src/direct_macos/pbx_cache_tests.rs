use super::*;
use crate::pbxproj_build::{PbxSourceFile, SourceLanguage};
use crate::unsupported::UnsupportedInput;

#[test]
fn rebase_pbx_project_paths_relocates_without_sibling_prefix_corruption() {
    let old_root = PathBuf::from("/tmp/xcloom-wt1");
    let new_root = PathBuf::from("/tmp/xcloom-wt2");
    let mut build_settings = BTreeMap::new();
    build_settings.insert(
        "OTHER_CFLAGS".into(),
        "-I/tmp/xcloom-wt1/Include -I/tmp/xcloom-wt10/Sibling".into(),
    );
    build_settings.insert("SRCROOT".into(), "/tmp/xcloom-wt1".into());
    let mut proj = PbxProject {
        source_root: old_root.clone(),
        pbxproj_path: old_root.join("App.xcodeproj/project.pbxproj"),
        local_spm_packages: vec![old_root.join("Packages/Core")],
        remote_spm_packages: Vec::new(),
        targets: vec![ResolvedPbxTarget {
            id: "T1".into(),
            name: "App".into(),
            product_name: "App".into(),
            module_name: "App".into(),
            product_type: "com.apple.product-type.application".into(),
            bundle_id: "com.example.app".into(),
            marketing_version: "1.0".into(),
            current_project_version: "1".into(),
            deployment_target: "17.0".into(),
            explicit_deployment_target: None,
            infoplist_file: Some(old_root.join("App/Info.plist")),
            info_plist_properties: plist::Dictionary::new(),
            generate_infoplist: false,
            code_sign_entitlements: None,
            inline_entitlements: None,
            bridging_header: Some(old_root.join("App/Bridge.h")),
            public_headers: vec![old_root.join("App/Pub.h")],
            private_headers: Vec::new(),
            project_headers: Vec::new(),
            prefix_header: None,
            modulemap_file: None,
            sources: vec![PbxSourceFile {
                path: old_root.join("App/Main.swift"),
                language: SourceLanguage::Swift,
                compiler_flags: vec!["-I/tmp/xcloom-wt1/Flags".into()],
            }],
            header_search_dirs: vec![
                old_root.join("App/Headers"),
                PathBuf::from("/tmp/xcloom-wt10/ExternalHeaders"),
            ],
            resources: vec![PbxResourceItem::XcAssets(
                old_root.join("App/Assets.xcassets"),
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
            build_settings,
            settings_diagnostics: Vec::new(),
        }],
        unsupported_inputs: vec![UnsupportedInput {
            category: "note".into(),
            target: Some("App".into()),
            item: "/tmp/xcloom-wt1/Item and /tmp/xcloom-wt10/Keep".into(),
            path: None,
        }],
        sync_group_roots: vec![old_root.join("App/Sync")],
        recursive_header_roots: vec![old_root.join("App/Headers")],
        cocoapods_pods_root: Some(old_root.join("Pods")),
        available_configurations: vec!["Debug".into()],
        test_target_ids: BTreeMap::new(),
    };

    assert!(rebase_pbx_project_paths(&mut proj, &old_root, &new_root));
    assert_eq!(proj.source_root, new_root);
    assert_eq!(
        proj.pbxproj_path,
        new_root.join("App.xcodeproj/project.pbxproj")
    );
    assert_eq!(
        proj.local_spm_packages,
        vec![new_root.join("Packages/Core")]
    );
    assert_eq!(proj.cocoapods_pods_root, Some(new_root.join("Pods")));
    let t = &proj.targets[0];
    assert_eq!(t.sources[0].path, new_root.join("App/Main.swift"));
    assert_eq!(
        t.sources[0].compiler_flags,
        vec!["-I/tmp/xcloom-wt2/Flags".to_string()]
    );
    assert_eq!(t.header_search_dirs[0], new_root.join("App/Headers"));
    assert_eq!(
        t.header_search_dirs[1],
        PathBuf::from("/tmp/xcloom-wt10/ExternalHeaders")
    );
    assert_eq!(
        t.build_settings["OTHER_CFLAGS"],
        "-I/tmp/xcloom-wt2/Include -I/tmp/xcloom-wt10/Sibling"
    );
    assert_eq!(t.build_settings["SRCROOT"], "/tmp/xcloom-wt2");
    assert_eq!(
        proj.unsupported_inputs[0].item,
        "/tmp/xcloom-wt2/Item and /tmp/xcloom-wt10/Keep"
    );
    // External header dir `/tmp/xcloom-wt10/ExternalHeaders` is outside `new_root`, so
    // `project_paths_confined_to` MUST mark this plan non-relocatable!
    assert!(!project_paths_confined_to(&proj, &new_root));
    proj.targets[0].header_search_dirs.pop();
    assert!(project_paths_confined_to(&proj, &new_root));
}

#[test]
fn rebase_string_prefix_enforces_left_and_right_boundaries() {
    let mut s =
        "/other/tmp/wt1/file -I/tmp/wt1/Inc \"-F/tmp/wt1/Fw\" {/tmp/wt1} [/tmp/wt1] //tmp/wt1"
            .to_string();
    rebase_string_prefix(&mut s, "/tmp/wt1", "/tmp/wt2");
    assert_eq!(
        s,
        "/other/tmp/wt1/file -I/tmp/wt2/Inc \"-F/tmp/wt2/Fw\" {/tmp/wt2} [/tmp/wt2] //tmp/wt1"
    );
}

#[test]
fn xcconfig_and_dynamic_tree_caches_invalidate_on_new_entries() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let cache = td.path().join("cache");
    let cfg_dir = repo.join("Config");
    let hdr_root = repo.join("Headers");
    let absent_sync = repo.join("SyncNew");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&hdr_root).unwrap();
    fs::write(cfg_dir.join("Base.xcconfig"), "A = 1\n").unwrap();

    let xc1 = collect_xcconfig_files_cached(&repo, &cache);
    assert_eq!(xc1, vec![cfg_dir.join("Base.xcconfig")]);
    fs::write(cfg_dir.join("Extra.xcconfig"), "B = 2\n").unwrap();
    let xc2 = collect_xcconfig_files_cached(&repo, &cache);
    assert_eq!(
        xc2,
        vec![
            cfg_dir.join("Base.xcconfig"),
            cfg_dir.join("Extra.xcconfig")
        ]
    );

    let d1 = compute_pbx_dynamic_tree_digest_cached(
        std::slice::from_ref(&absent_sync),
        std::slice::from_ref(&hdr_root),
        &repo,
        &cache,
    );
    fs::create_dir_all(hdr_root.join("Sub")).unwrap();
    let d2 = compute_pbx_dynamic_tree_digest_cached(
        std::slice::from_ref(&absent_sync),
        std::slice::from_ref(&hdr_root),
        &repo,
        &cache,
    );
    assert_ne!(
        d1, d2,
        "adding a header subdir must invalidate dynamic tree digest"
    );

    fs::create_dir_all(&absent_sync).unwrap();
    fs::write(absent_sync.join("Added.swift"), "let x = 1\n").unwrap();
    let d3 = compute_pbx_dynamic_tree_digest_cached(
        std::slice::from_ref(&absent_sync),
        std::slice::from_ref(&hdr_root),
        &repo,
        &cache,
    );
    assert_ne!(
        d2, d3,
        "creating a previously absent sync root must invalidate digest"
    );
}
