use super::*;

#[test]
fn args_follow_cpp_xcspec_and_receipt_tracks_the_sources() {
    let mut s: BTreeMap<String, String> = [
        ("INFOPLIST_PREPROCESS", "YES"),
        (
            "INFOPLIST_PREPROCESSOR_DEFINITIONS",
            "$(inherited) FLAVOR=$(FLAV) DEBUG",
        ),
        ("FLAV", "beta"),
        ("INFOPLIST_PREFIX_HEADER", "Config/plist-prefix.h"),
        ("INFOPLIST_OTHER_PREPROCESSOR_FLAGS", "-traditional"),
    ]
    .iter()
    .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
    .collect();
    let root = Path::new("/P");
    let prefix = prefix_header(&s, root);
    assert_eq!(
        prefix.as_deref(),
        Some(Path::new("/P/Config/plist-prefix.h"))
    );
    let args = preprocess_args(
        &s,
        "arm64-apple-ios17.0-simulator",
        Path::new("/SDK"),
        Path::new("/P/Info.plist"),
        Path::new("/W/Info.plist"),
        prefix.as_deref(),
    );
    assert_eq!(
        args,
        [
            "-E",
            "-P",
            "-x",
            "c",
            "-Wno-trigraphs",
            "/P/Info.plist",
            "-target",
            "arm64-apple-ios17.0-simulator",
            "-isysroot",
            "/SDK",
            "-DFLAVOR=beta",
            "-DDEBUG",
            "-include",
            "/P/Config/plist-prefix.h",
            "-traditional",
            "-o",
            "/W/Info.plist"
        ]
    );
    assert!(receipt_inputs(&s, root).is_empty());
    s.insert(PREPROCESSED_FROM_KEY.into(), "/P/Info.plist".into());
    assert_eq!(
        receipt_inputs(&s, root),
        [
            PathBuf::from("/P/Info.plist"),
            PathBuf::from("/P/Config/plist-prefix.h")
        ]
    );
}

#[test]
fn defers_targets_with_direct_or_transitive_aggregate_dependencies() {
    let mk = |id: &str, ptype: &str, deps: &[&str]| crate::pbxproj_build::ResolvedPbxTarget {
        id: id.into(),
        name: id.into(),
        product_name: id.into(),
        module_name: id.into(),
        bundle_id: format!("io.xcloom.{id}"),
        product_type: ptype.into(),
        deployment_target: "17.0".into(),
        explicit_deployment_target: None,
        marketing_version: "1.0".into(),
        current_project_version: "1".into(),
        infoplist_file: None,
        info_plist_properties: plist::Dictionary::new(),
        generate_infoplist: false,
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
        dependency_target_ids: deps.iter().map(|s| (*s).to_string()).collect(),
        dep_embed_subdirs: BTreeMap::new(),
        dep_keep_headers: Vec::new(),
        swift_package_products: Vec::new(),
        embedded_spm_products: Vec::new(),
        embedded_xcframeworks: Vec::new(),
        shell_script_phases: Vec::new(),
        settings_diagnostics: Vec::new(),
    };
    let proj = PbxProject {
        pbxproj_path: PathBuf::from("/P/Demo.xcodeproj/project.pbxproj"),
        source_root: PathBuf::from("/P"),
        available_configurations: vec!["Debug".into()],
        targets: vec![
            mk("AGG", crate::unsupported::PRODUCT_TYPE_AGGREGATE, &[]),
            mk("LIB", "com.apple.product-type.library.static", &[]),
            mk("FW", "com.apple.product-type.framework", &["AGG"]),
            mk("APP", "com.apple.product-type.application", &["FW", "LIB"]),
        ],
        local_spm_packages: Vec::new(),
        remote_spm_packages: Vec::new(),
        unsupported_inputs: Vec::new(),
        cocoapods_pods_root: None,
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        test_target_ids: BTreeMap::new(),
    };
    let all: BTreeSet<String> = ["AGG", "LIB", "FW", "APP"]
        .into_iter()
        .map(String::from)
        .collect();
    let deferred = target_ids_depending_on_script_targets(&proj, &all);
    assert!(
        deferred.contains("FW"),
        "direct dependent of aggregate must defer"
    );
    assert!(
        deferred.contains("APP"),
        "transitive dependent of aggregate must defer"
    );
    assert!(
        !deferred.contains("LIB"),
        "independent library should preprocess eagerly"
    );
    assert!(
        !deferred.contains("AGG"),
        "aggregate target itself has no Info.plist to defer"
    );
}
