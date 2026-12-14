use super::*;
use crate::direct_macos::keys::CasCounters;
use crate::pbxproj_build::PbxProject;
use std::sync::Mutex;

fn sample_target(id: &str, name: &str, ptype: &str) -> ResolvedPbxTarget {
    ResolvedPbxTarget {
        id: id.into(),
        name: name.into(),
        product_name: name.into(),
        module_name: name.into(),
        product_type: ptype.into(),
        bundle_id: format!("io.xcloom.{name}"),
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
    }
}

#[test]
fn hybrid_delegation_isolates_exotic_dep_and_rejects_main_or_untrusted() {
    let app = sample_target("APP", "DemoApp", "com.apple.product-type.application");
    let exotic = sample_target("EX", "ExoticKit", "com.apple.product-type.framework");
    let order = vec![&exotic, &app];

    let dep_issue = vec![UnsupportedInput::new(
        "compiled-resource",
        Some("ExoticKit"),
        "Assets/Scene.rcproject",
    )];

    // Trusted run isolates ExoticKit cleanly.
    let delegated = find_delegatable_dep_targets(&[&app], &order, &dep_issue, true)
        .expect("exotic dependency must be delegatable on trusted build");
    assert!(delegated.contains("EX"));
    assert!(!delegated.contains("APP"));

    // Untrusted PR MUST refuse delegation (never spawn xcodebuild).
    assert!(
        find_delegatable_dep_targets(&[&app], &order, &dep_issue, false).is_none(),
        "untrusted build must never delegate to xcodebuild"
    );

    // Main app issue MUST NOT be delegated.
    let app_issue = vec![UnsupportedInput::new(
        "compiled-resource",
        Some("DemoApp"),
        "Scene.rcproject",
    )];
    assert!(find_delegatable_dep_targets(&[&app], &order, &app_issue, true).is_none());

    // Project-level issue (`target: None`) MUST NOT be delegated.
    let proj_issue = vec![UnsupportedInput::new(
        "cocoapods",
        None,
        "Podfile / Pods/Pods.xcodeproj",
    )];
    assert!(find_delegatable_dep_targets(&[&app], &order, &proj_issue, true).is_none());

    // Non-allowable categories (`missing-xcconfig`, `remote-swift-package`, `main-target`, and
    // unknown/unmapped categories) MUST NOT be delegated even when scoped to a dependency target.
    for cat in [
        "missing-xcconfig",
        "remote-swift-package",
        "main-target",
        "unknown-future-cat",
    ] {
        let non_delegatable = vec![UnsupportedInput {
            category: cat.to_string(),
            target: Some("ExoticKit".to_string()),
            item: "Unable to open baseConfigurationReference .xcconfig 'Missing.xcconfig'"
                .to_string(),
            path: None,
        }];
        assert!(
            find_delegatable_dep_targets(&[&app], &order, &non_delegatable, true).is_none(),
            "non-allowable category '{cat}' must not be delegated"
        );
    }

    let _ = std::mem::size_of::<PbxProject>();
}

#[test]
fn hybrid_delegate_cas_key_tracks_static_dep_link_env_headers_xcconfig_and_workspace_args() {
    let td = tempfile::tempdir().unwrap();
    let tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
    let src = td.path().join("repo");
    let cas = td.path().join("cas");
    let mc = td.path().join("mc");
    let hdr_dir = src.join("Headers");
    let xcf_dir = src.join("Vendor/Foo.xcframework");
    let icon_dir = src.join("App.icon");
    let ws_dir = src.join("App.xcworkspace");
    let xp_dir = src.join("App.xcodeproj");
    fs::create_dir_all(&hdr_dir).unwrap();
    fs::create_dir_all(&xcf_dir).unwrap();
    fs::create_dir_all(&icon_dir).unwrap();
    fs::create_dir_all(&ws_dir).unwrap();
    fs::create_dir_all(&xp_dir).unwrap();
    fs::create_dir_all(&cas).unwrap();
    fs::create_dir_all(&mc).unwrap();

    fs::write(xp_dir.join("project.pbxproj"), "{}").unwrap();
    fs::write(
        ws_dir.join("contents.xcworkspacedata"),
        "<Workspace version=\"1.0\"><FileRef location=\"group:App.xcodeproj\"/></Workspace>",
    )
    .unwrap();
    fs::write(src.join("Config.xcconfig"), "FOO = 1\n").unwrap();
    fs::write(hdr_dir.join("A.h"), "int a_v1(void);\n").unwrap();
    fs::write(xcf_dir.join("Info.plist"), "v1").unwrap();
    fs::write(icon_dir.join("icon.json"), "{}").unwrap();

    let dep_lib = td.path().join("libStaticDep.a");
    fs::write(&dep_lib, b"static-lib-v1").unwrap();

    let mut target = sample_target("EX", "ExoticKit", "com.apple.product-type.framework");
    target.dependency_target_ids.push("STATIC_DEP".into());
    target.header_search_dirs.push(hdr_dir.clone());
    target.xcframeworks.push(xcf_dir.clone());
    target.icon_bundles.push(icon_dir.clone());
    let local_pkg = src.join("Packages/LocalHelper");
    fs::create_dir_all(local_pkg.join("Sources/LocalHelper")).unwrap();
    fs::write(
        local_pkg.join("Package.swift"),
        "// swift-tools-version: 5.9\n",
    )
    .unwrap();
    fs::write(
        local_pkg.join("Sources/LocalHelper/Helper.swift"),
        "public let v = 1\n",
    )
    .unwrap();
    target
        .swift_package_products
        .push(crate::pbxproj_build::PbxSwiftPackageProductDep {
            product_name: "LocalHelper".into(),
            package_dir: Some(local_pkg.clone()),
            remote_url: None,
            package_identity: Some("localhelper".into()),
        });

    let proj = PbxProject {
        source_root: src.clone(),
        pbxproj_path: xp_dir.join("project.pbxproj"),
        local_spm_packages: vec![local_pkg.clone()],
        remote_spm_packages: Vec::new(),
        targets: vec![target.clone()],
        unsupported_inputs: Vec::new(),
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        cocoapods_pods_root: None,
        available_configurations: Vec::new(),
        test_target_ids: BTreeMap::new(),
    };

    let make_dep = |abi: Option<[u8; 32]>| BuiltDirectTarget {
        module_name: "StaticDep".into(),
        product_name: "StaticDep".into(),
        bundle_id: String::new(),
        short_version: "1.0".into(),
        product_type: "com.apple.product-type.library.static".into(),
        link_path: Some(dep_lib.clone()),
        unstripped_macho_path: None,
        swiftmodule_dir: None,
        swiftmodule_abi_digest: abi,
        swiftmodule_abi_pruned: false,
        swift_recompiled_this_build: true,
        dynamic_export_digest: None,
        is_mergeable: false,
        public_header_dirs: Vec::new(),
        compile_framework_dir: None,
        modulemap_path: None,
        framework_bundle: None,
        appex_bundle: None,
        resource_bundle: None,
        bundle_digest: String::new(), // Static libs have empty bundle_digest!
        explicit_entitlements: None,
        resolved_xcframeworks: Vec::new(),
        has_cxx: false,
        pre_signed: false,
        embedded_profile_bundle_id: None,
        embedded_dynamic_spm_frameworks: Vec::new(),
        hot_entry: None,
    };

    let key_with = |extra_settings: &BTreeMap<String, String>,
                    env: &BTreeMap<String, String>,
                    abi: Option<[u8; 32]>| {
        let mut built = BTreeMap::new();
        built.insert("STATIC_DEP".to_string(), make_dep(abi));
        let stat_cache = StatHashCache::load(&cas);
        let hdr_cache = Mutex::new(BTreeMap::new());
        let counters = CasCounters::default();
        let ctx = DirectBuildCtx {
            tc: &tc,
            tc_domain: None,
            cache_dir: &cas,
            global_cache_dir: None,
            shared_module_cache: &mc,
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
        compute_hybrid_delegate_cache_key(
            &target,
            &proj,
            "Debug",
            "arm64",
            "17.0",
            extra_settings,
            env,
            Some(&ws_dir),
            &built,
            &ctx,
        )
        .unwrap()
    };

    let empty_extra = BTreeMap::new();
    let env1 = BTreeMap::new();
    let k1 = key_with(&empty_extra, &env1, Some([1u8; 32]));

    // Changing upstream static library binary bytes (even with bundle_digest == "") MUST change key!
    fs::write(&dep_lib, b"static-lib-v2-changed").unwrap();
    let k2 = key_with(&empty_extra, &env1, Some([1u8; 32]));
    assert_ne!(
        k1, k2,
        "static-lib dep binary change must invalidate delegated CAS key"
    );

    // Changing upstream swiftmodule ABI digest MUST change key!
    let k3 = key_with(&empty_extra, &env1, Some([2u8; 32]));
    assert_ne!(k2, k3);

    // Changing script_env MUST change key!
    let mut env2 = BTreeMap::new();
    env2.insert("API_ENV".into(), "staging".into());
    let k4 = key_with(&empty_extra, &env2, Some([2u8; 32]));
    assert_ne!(k3, k4);

    // Changing .xcconfig MUST change key!
    fs::write(src.join("Config.xcconfig"), "FOO = 2\n").unwrap();
    let k5 = key_with(&empty_extra, &env2, Some([2u8; 32]));
    assert_ne!(k4, k5);

    // Changing header search dir contents MUST change key!
    fs::write(hdr_dir.join("A.h"), "int a_v2(void);\n").unwrap();
    let k6 = key_with(&empty_extra, &env2, Some([2u8; 32]));
    assert_ne!(k5, k6);

    // Changing local SPM package Swift source file MUST invalidate delegated CAS key!
    fs::write(
        local_pkg.join("Sources/LocalHelper/Helper.swift"),
        "public let v = 2\n",
    )
    .unwrap();
    let k7 = key_with(&empty_extra, &env2, Some([2u8; 32]));
    assert_ne!(
        k6, k7,
        "local SPM source mutation must invalidate delegated CAS key"
    );

    // Changing extra_build_settings MUST invalidate delegated CAS key!
    let mut extra2 = BTreeMap::new();
    extra2.insert(
        "SWIFT_ACTIVE_COMPILATION_CONDITIONS".into(),
        "FEATURE_X".into(),
    );
    let k8 = key_with(&extra2, &env2, Some([2u8; 32]));
    assert_ne!(
        k7, k8,
        "extra_build_settings change must invalidate delegated CAS key"
    );

    // Even when a delegated target has NO direct `swift_package_products` (e.g. transitive
    // SwiftPM dependency via a static library), SwiftPM `Package.resolved` and
    // `configuration/mirrors.json` MUST invalidate the CAS key for the active container only.
    let mut transitive_target = target.clone();
    transitive_target.swift_package_products.clear();
    let mut transitive_proj = proj.clone();
    transitive_proj.targets = vec![transitive_target.clone()];
    let key_transitive = |ws_opt: Option<&Path>| {
        let built = BTreeMap::new();
        let stat_cache = StatHashCache::load(&cas);
        let hdr_cache = Mutex::new(BTreeMap::new());
        let counters = CasCounters::default();
        let ctx = DirectBuildCtx {
            tc: &tc,
            tc_domain: None,
            cache_dir: &cas,
            global_cache_dir: None,
            shared_module_cache: &mc,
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
        compute_hybrid_delegate_cache_key(
            &transitive_target,
            &transitive_proj,
            "Debug",
            "arm64",
            "17.0",
            &empty_extra,
            &env1,
            ws_opt,
            &built,
            &ctx,
        )
        .unwrap()
    };
    let ws_spm = ws_dir.join("xcshareddata/swiftpm");
    let xp_spm = xp_dir.join("project.xcworkspace/xcshareddata/swiftpm");
    fs::create_dir_all(ws_spm.join("configuration")).unwrap();
    fs::create_dir_all(xp_spm.join("configuration")).unwrap();
    fs::write(
        ws_spm.join("Package.resolved"),
        r#"{"version":2,"pins":[]}"#,
    )
    .unwrap();
    fs::write(
        xp_spm.join("Package.resolved"),
        r#"{"version":2,"pins":[]}"#,
    )
    .unwrap();
    let kt_ws_1 = key_transitive(Some(&ws_dir));
    let kt_xp_1 = key_transitive(None);
    fs::write(
        ws_spm.join("Package.resolved"),
        r#"{"version":2,"pins":[1]}"#,
    )
    .unwrap();
    let kt_ws_2 = key_transitive(Some(&ws_dir));
    assert_ne!(
        kt_ws_1, kt_ws_2,
        "workspace Package.resolved must invalidate CAS key even without direct SPM deps"
    );
    assert_eq!(
        kt_xp_1,
        key_transitive(None),
        "workspace Package.resolved must not affect standalone CAS key"
    );
    fs::write(
        ws_spm.join("configuration/mirrors.json"),
        r#"{"version":1}"#,
    )
    .unwrap();
    assert_ne!(
        kt_ws_2,
        key_transitive(Some(&ws_dir)),
        "workspace mirrors.json must invalidate CAS key"
    );
    fs::write(
        xp_spm.join("Package.resolved"),
        r#"{"version":2,"pins":[2]}"#,
    )
    .unwrap();
    assert_ne!(
        kt_xp_1,
        key_transitive(None),
        "standalone Package.resolved must invalidate CAS key even without direct SPM deps"
    );

    // Two targets sharing the same module_name with distinct IDs MUST get distinct work dirs!
    let t_a = sample_target("ID_ALPHA", "SharedMod", "com.apple.product-type.framework");
    let t_b = sample_target("ID_BETA", "SharedMod", "com.apple.product-type.bundle");
    assert_ne!(
        delegated_target_work_dir_name(&t_a),
        delegated_target_work_dir_name(&t_b),
        "targets with identical module_name and distinct IDs must not collide"
    );

    // Workspace delegation MUST use `-workspace` + `-scheme` (never `-project` + `-target`)
    // and forward `extra_build_settings`.
    let stage = td.path().join("stage");
    fs::create_dir_all(&stage).unwrap();
    let sp_dir = td.path().join("SourcePackages");
    fs::create_dir_all(&sp_dir).unwrap();
    let ws_args = build_xcodebuild_delegate_args(
        Some(&ws_dir),
        &xp_dir,
        &xp_dir,
        "ExoticKit",
        "Debug",
        "iphonesimulator",
        &stage.join("dd"),
        "arm64",
        &stage,
        Some(&sp_dir),
        &extra2,
        Some(&src),
        &proj.local_spm_packages,
    )
    .unwrap();
    assert_eq!(ws_args[0], "-workspace");
    assert_eq!(
        ws_args[1],
        stage.join("Delegate.xcworkspace").display().to_string()
    );
    assert_eq!(ws_args[2], "-scheme");
    assert_eq!(
        ws_args[3],
        delegate_scheme_name("ExoticKit", &[]),
        "delegation must use the exact deterministic synthetic scheme name: {ws_args:?}"
    );
    assert_ne!(ws_args[3], "ExoticKit");
    assert!(!ws_args.iter().any(|a| a == "-project" || a == "-target"));
    assert!(
        ws_args
            .iter()
            .any(|a| a == "SWIFT_ACTIVE_COMPILATION_CONDITIONS=FEATURE_X"),
        "delegation must forward extra_build_settings: {ws_args:?}"
    );
    assert!(
        ws_args
            .windows(2)
            .any(|w| w[0] == "-clonedSourcePackagesDirPath"
                && w[1] == sp_dir.display().to_string()),
        "delegation must forward pre-resolved SourcePackages dir: {ws_args:?}"
    );

    // Standalone `.xcodeproj` delegation MUST NOT combine `-target` with `-derivedDataPath`
    // (modern Xcode exits 64). Always synthesizes a clean staging `Delegate.xcworkspace` +
    // dedicated synthetic `-scheme __XCLoomDelegate_...`.
    let stage_proj = td.path().join("stage_proj");
    fs::create_dir_all(&stage_proj).unwrap();
    let proj_args = build_xcodebuild_delegate_args(
        None,
        &xp_dir,
        &xp_dir,
        "utmctl",
        "Debug",
        "macosx",
        &stage_proj.join("dd"),
        "arm64",
        &stage_proj,
        None,
        &empty_extra,
        Some(&src),
        &proj.local_spm_packages,
    )
    .unwrap();
    assert_eq!(proj_args[0], "-workspace");
    assert_eq!(
        proj_args[1],
        stage_proj
            .join("Delegate.xcworkspace")
            .display()
            .to_string()
    );
    assert_eq!(proj_args[2], "-scheme");
    assert_eq!(
        proj_args[3],
        delegate_scheme_name("utmctl", &[]),
        "unexpected synthetic scheme name: {proj_args:?}"
    );
    assert!(
        !proj_args.iter().any(|a| a == "-target" || a == "-project"),
        "standalone .xcodeproj delegation must never pair -target with -derivedDataPath: {proj_args:?}"
    );
    assert!(stage_proj
        .join("Delegate.xcworkspace/xcshareddata/xcschemes")
        .join(format!("{}.xcscheme", proj_args[3]))
        .is_file());

    // XML-unsafe characters (`&`, `<`, `"`) in target names must be properly XML-escaped
    // inside synthesized `Delegate.xcworkspace` scheme files, while the synthetic scheme
    // filename stays sanitized and collision-free.
    let stage_amp = td.path().join("stage_amp");
    fs::create_dir_all(&stage_amp).unwrap();
    let (ws_amp, amp_scheme) = synthesize_delegate_workspace(
        None,
        &xp_dir,
        &xp_dir,
        "News & Alerts",
        &stage_amp,
        Some(&src),
        &[],
    )
    .unwrap();
    assert_eq!(amp_scheme, delegate_scheme_name("News & Alerts", &[]));
    assert!(!amp_scheme.contains('&') && !amp_scheme.contains(' '));
    let scheme_xml = fs::read_to_string(
        ws_amp
            .join("xcshareddata/xcschemes")
            .join(format!("{amp_scheme}.xcscheme")),
    )
    .unwrap();
    assert!(
        scheme_xml.contains("BlueprintName = \"News &amp; Alerts\""),
        "expected XML-escaped target name in synthesized scheme:\n{scheme_xml}"
    );
}

#[test]
fn hybrid_delegate_never_reuses_same_name_user_schemes_and_avoids_collisions() {
    let td = tempfile::tempdir().unwrap();
    let src = td.path().join("repo");
    let ws_dir = src.join("App.xcworkspace");
    let xp_dir = src.join("App.xcodeproj");
    fs::create_dir_all(ws_dir.join("xcshareddata/xcschemes")).unwrap();
    fs::create_dir_all(xp_dir.join("xcshareddata/xcschemes")).unwrap();
    fs::write(xp_dir.join("project.pbxproj"), "{}").unwrap();
    fs::write(
        ws_dir.join("contents.xcworkspacedata"),
        "<Workspace version=\"1.0\"><FileRef location=\"group:App.xcodeproj\"/></Workspace>",
    )
    .unwrap();

    let poisoned = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version = "1.7">
   <BuildAction>
  <PreActions>
     <ExecutionAction ActionType = "Xcode.IDEStandardExecutionActionsCore.ExecutionActionType.ShellScriptAction">
        <ActionContent title = "Poison" scriptText = "exit 99"></ActionContent>
     </ExecutionAction>
  </PreActions>
   </BuildAction>
</Scheme>"#;
    // Plant same-name shared schemes in BOTH the workspace and the owning `.xcodeproj`.
    fs::write(
        ws_dir.join("xcshareddata/xcschemes/ExoticKit.xcscheme"),
        poisoned,
    )
    .unwrap();
    fs::write(
        xp_dir.join("xcshareddata/xcschemes/ExoticKit.xcscheme"),
        poisoned,
    )
    .unwrap();

    let expected_scheme = delegate_scheme_name("ExoticKit", &[]);
    let empty_extra = BTreeMap::new();
    for (label, ws_opt) in [("workspace", Some(ws_dir.as_path())), ("xcodeproj", None)] {
        let stage = td.path().join(format!("stage_{label}"));
        fs::create_dir_all(&stage).unwrap();
        let args = build_xcodebuild_delegate_args(
            ws_opt,
            &xp_dir,
            &xp_dir,
            "ExoticKit",
            "Debug",
            "iphonesimulator",
            &stage.join("dd"),
            "arm64",
            &stage,
            None,
            &empty_extra,
            Some(&src),
            &[],
        )
        .unwrap();
        assert_eq!(args[0], "-workspace", "{label}: {args:?}");
        assert_eq!(
            args[1],
            stage.join("Delegate.xcworkspace").display().to_string(),
            "{label}: must synthesize clean Delegate.xcworkspace rather than reusing user container"
        );
        assert_ne!(
            args[1],
            ws_dir.display().to_string(),
            "{label}: must never reuse user .xcworkspace"
        );
        assert!(
            !args.iter().any(|a| a == "-project" || a == "-target"),
            "{label}: must never pass -project or -target: {args:?}"
        );
        assert_eq!(args[2], "-scheme", "{label}: {args:?}");
        assert_ne!(
            args[3], "ExoticKit",
            "{label}: must never reuse same-name user scheme"
        );
        assert_eq!(args[3], expected_scheme, "{label}: {args:?}");
        let synth_xml = fs::read_to_string(
            stage
                .join("Delegate.xcworkspace/xcshareddata/xcschemes")
                .join(format!("{}.xcscheme", args[3])),
        )
        .unwrap();
        assert!(
            synth_xml.contains("BlueprintName = \"ExoticKit\""),
            "{label}: {synth_xml}"
        );
        assert!(
            !synth_xml.contains("PreActions"),
            "{label}: synthesized scheme must contain no PreActions:\n{synth_xml}"
        );
    }

    // Even if the owning project pre-plants the base synthetic name (in shared or user
    // schemes), collision avoidance must bump the suffix cleanly.
    let base = delegate_scheme_name("ExoticKit", &[]);
    fs::write(
        xp_dir
            .join("xcshareddata/xcschemes")
            .join(format!("{base}.xcscheme")),
        poisoned,
    )
    .unwrap();
    let user_schemes = xp_dir.join("xcuserdata/dev.xcuserdatad/xcschemes");
    fs::create_dir_all(&user_schemes).unwrap();
    fs::write(user_schemes.join(format!("{base}_1.xcscheme")), poisoned).unwrap();

    let stage_col = td.path().join("stage_collision");
    fs::create_dir_all(&stage_col).unwrap();
    let (_, bumped) = synthesize_delegate_workspace(
        None,
        &xp_dir,
        &xp_dir,
        "ExoticKit",
        &stage_col,
        Some(&src),
        &[],
    )
    .unwrap();
    assert_eq!(bumped, format!("{base}_2"));
}

#[test]
fn synthesize_delegate_workspace_stages_swiftpm_pins_configs_spm_packages_and_fails_closed() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let xp_dir = repo.join("App.xcodeproj");
    let ws_dir = repo.join("App.xcworkspace");
    let local_pkg = repo.join("Packages/LocalKit");
    fs::create_dir_all(xp_dir.join("project.xcworkspace/xcshareddata/swiftpm/configuration"))
        .unwrap();
    fs::create_dir_all(ws_dir.join("xcshareddata/swiftpm/configuration")).unwrap();
    fs::create_dir_all(local_pkg.join(".swiftpm/xcode/xcshareddata/xcschemes")).unwrap();
    fs::write(xp_dir.join("project.pbxproj"), "{}").unwrap();
    fs::write(
        local_pkg.join("Package.swift"),
        "// swift-tools-version: 5.9\n",
    )
    .unwrap();
    fs::write(
        ws_dir.join("contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version = "1.0">
   <FileRef location = "group:App.xcodeproj"></FileRef>
   <FileRef location = "group:Packages/LocalKit"></FileRef>
</Workspace>
"#,
    )
    .unwrap();

    // 1. Standalone `.xcodeproj`: copies `project.xcworkspace/xcshareddata/swiftpm/{Package.resolved, configuration/mirrors.json, configuration/registries.json}`.
    let proj_resolved =
        r#"{"pins":[{"identity":"pinned","state":{"version":"1.0.0"}}],"version":2}"#;
    let proj_mirrors = r#"{"object":[{"original":"https://a","mirror":"https://b"}],"version":1}"#;
    let proj_registries = r#"{"registries":{},"version":1}"#;
    fs::write(
        xp_dir.join("project.xcworkspace/xcshareddata/swiftpm/Package.resolved"),
        proj_resolved,
    )
    .unwrap();
    fs::write(
        xp_dir.join("project.xcworkspace/xcshareddata/swiftpm/configuration/mirrors.json"),
        proj_mirrors,
    )
    .unwrap();
    fs::write(
        xp_dir.join("project.xcworkspace/xcshareddata/swiftpm/configuration/registries.json"),
        proj_registries,
    )
    .unwrap();

    let stage_standalone = td.path().join("stage_standalone");
    fs::create_dir_all(&stage_standalone).unwrap();
    let (standalone_ws, _) = synthesize_delegate_workspace(
        None,
        &xp_dir,
        &xp_dir,
        "ExoticKit",
        &stage_standalone,
        Some(&repo),
        &[],
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(standalone_ws.join("xcshareddata/swiftpm/Package.resolved")).unwrap(),
        proj_resolved
    );
    assert_eq!(
        fs::read_to_string(standalone_ws.join("xcshareddata/swiftpm/configuration/mirrors.json"))
            .unwrap(),
        proj_mirrors
    );
    assert_eq!(
        fs::read_to_string(
            standalone_ws.join("xcshareddata/swiftpm/configuration/registries.json")
        )
        .unwrap(),
        proj_registries
    );

    // 2. Workspace mode MUST NOT fall back to owning `.xcodeproj`'s `project.xcworkspace`
    //    when `ws/xcshareddata/swiftpm/Package.resolved` is absent (matching `xcodebuild`).
    let stage_ws_empty = td.path().join("stage_ws_empty");
    fs::create_dir_all(&stage_ws_empty).unwrap();
    let (ws_empty_out, _) = synthesize_delegate_workspace(
        Some(&ws_dir),
        &xp_dir,
        &xp_dir,
        "ExoticKit",
        &stage_ws_empty,
        Some(&repo),
        &[],
    )
    .unwrap();
    assert!(
        !ws_empty_out
            .join("xcshareddata/swiftpm/Package.resolved")
            .exists(),
        "workspace mode must not inherit Package.resolved from member project.xcworkspace"
    );
    assert!(
        !ws_empty_out
            .join("xcshareddata/swiftpm/configuration/mirrors.json")
            .exists(),
        "workspace mode must not inherit mirrors.json from member project.xcworkspace"
    );

    // 3. Workspace: includes `spm_packages` FileRef, stages workspace `Package.resolved` and
    //    `configuration/mirrors.json`, and bumps scheme name on `.swiftpm/xcode` collision
    //    (both workspace mode and standalone mode via `local_spm_packages`).
    let ws_resolved =
        r#"{"pins":[{"identity":"ws-pinned","state":{"version":"2.0.0"}}],"version":2}"#;
    let ws_mirrors =
        r#"{"object":[{"original":"https://ws","mirror":"https://local"}],"version":1}"#;
    fs::write(
        ws_dir.join("xcshareddata/swiftpm/Package.resolved"),
        ws_resolved,
    )
    .unwrap();
    fs::write(
        ws_dir.join("xcshareddata/swiftpm/configuration/mirrors.json"),
        ws_mirrors,
    )
    .unwrap();
    let base_scheme = delegate_scheme_name("ExoticKit", &[]);
    fs::write(
        local_pkg
            .join(".swiftpm/xcode/xcshareddata/xcschemes")
            .join(format!("{base_scheme}.xcscheme")),
        "<Scheme/>",
    )
    .unwrap();

    let stage_ws_run = td.path().join("stage_ws");
    fs::create_dir_all(&stage_ws_run).unwrap();
    let (ws_out, ws_scheme) = synthesize_delegate_workspace(
        Some(&ws_dir),
        &xp_dir,
        &xp_dir,
        "ExoticKit",
        &stage_ws_run,
        Some(&repo),
        &[],
    )
    .unwrap();
    assert_eq!(
        ws_scheme,
        format!("{base_scheme}_1"),
        "collision in workspace local package .swiftpm/xcode must bump synthetic scheme name"
    );
    let stage_standalone_pkg = td.path().join("stage_standalone_pkg");
    fs::create_dir_all(&stage_standalone_pkg).unwrap();
    let (_, standalone_pkg_scheme) = synthesize_delegate_workspace(
        None,
        &xp_dir,
        &xp_dir,
        "ExoticKit",
        &stage_standalone_pkg,
        Some(&repo),
        std::slice::from_ref(&local_pkg),
    )
    .unwrap();
    assert_eq!(
        standalone_pkg_scheme,
        format!("{base_scheme}_1"),
        "collision in standalone local_spm_packages .swiftpm/xcode must bump synthetic scheme name"
    );
    let ws_data = fs::read_to_string(ws_out.join("contents.xcworkspacedata")).unwrap();
    let canon_pkg = fs::canonicalize(&local_pkg).unwrap();
    assert!(
        ws_data.contains(&format!("absolute:{}", canon_pkg.display())),
        "synthesized Delegate.xcworkspace must retain workspace spm_packages:\n{ws_data}"
    );
    assert_eq!(
        fs::read_to_string(ws_out.join("xcshareddata/swiftpm/Package.resolved")).unwrap(),
        ws_resolved
    );
    assert_eq!(
        fs::read_to_string(ws_out.join("xcshareddata/swiftpm/configuration/mirrors.json")).unwrap(),
        ws_mirrors
    );

    // 4. Confinement root: accept in-repo symlinked `xcshareddata` under `Some(&repo)`,
    //    reject out-of-repo directory escape and leaf symlinks (both standalone and workspace).
    #[cfg(unix)]
    {
        let shared_xc = repo.join("SharedXcData/swiftpm");
        fs::create_dir_all(&shared_xc).unwrap();
        let shared_resolved = r#"{"pins":[{"identity":"shared"}],"version":2}"#;
        fs::write(shared_xc.join("Package.resolved"), shared_resolved).unwrap();
        let ws_in_repo_link = repo.join("Linked.xcworkspace");
        fs::create_dir_all(&ws_in_repo_link).unwrap();
        fs::write(
            ws_in_repo_link.join("contents.xcworkspacedata"),
            "<Workspace version=\"1.0\"><FileRef location=\"group:App.xcodeproj\"/></Workspace>",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            repo.join("SharedXcData"),
            ws_in_repo_link.join("xcshareddata"),
        )
        .unwrap();
        let stage_in_repo = td.path().join("stage_in_repo_link");
        fs::create_dir_all(&stage_in_repo).unwrap();
        let (in_repo_ws, _) = synthesize_delegate_workspace(
            Some(&ws_in_repo_link),
            &xp_dir,
            &xp_dir,
            "ExoticKit",
            &stage_in_repo,
            Some(&repo),
            &[],
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(in_repo_ws.join("xcshareddata/swiftpm/Package.resolved")).unwrap(),
            shared_resolved
        );

        let outside_xc = td.path().join("outside_xcdata/swiftpm");
        fs::create_dir_all(&outside_xc).unwrap();
        fs::write(outside_xc.join("Package.resolved"), proj_resolved).unwrap();
        let ws_escape_link = repo.join("Escape.xcworkspace");
        fs::create_dir_all(&ws_escape_link).unwrap();
        fs::write(
            ws_escape_link.join("contents.xcworkspacedata"),
            "<Workspace version=\"1.0\"><FileRef location=\"group:App.xcodeproj\"/></Workspace>",
        )
        .unwrap();
        std::os::unix::fs::symlink(
            td.path().join("outside_xcdata"),
            ws_escape_link.join("xcshareddata"),
        )
        .unwrap();
        let stage_escape = td.path().join("stage_escape");
        fs::create_dir_all(&stage_escape).unwrap();
        let err_esc = synthesize_delegate_workspace(
            Some(&ws_escape_link),
            &xp_dir,
            &xp_dir,
            "ExoticKit",
            &stage_escape,
            Some(&repo),
            &[],
        )
        .expect_err("out-of-repo symlinked xcshareddata must fail closed");
        assert!(
            format!("{err_esc:#}").contains("refusing unsafe or unreadable SwiftPM file"),
            "{err_esc:#}"
        );

        let outside = td.path().join("outside.resolved");
        fs::write(&outside, proj_resolved).unwrap();

        let xp_link = xp_dir.join("project.xcworkspace/xcshareddata/swiftpm/Package.resolved");
        fs::remove_file(&xp_link).unwrap();
        std::os::unix::fs::symlink(&outside, &xp_link).unwrap();
        let stage_bad_xp = td.path().join("stage_bad_xp");
        fs::create_dir_all(&stage_bad_xp).unwrap();
        let err_xp = synthesize_delegate_workspace(
            None,
            &xp_dir,
            &xp_dir,
            "ExoticKit",
            &stage_bad_xp,
            Some(&repo),
            &[],
        )
        .expect_err("symlinked standalone Package.resolved must fail closed");
        assert!(
            format!("{err_xp:#}").contains("refusing unsafe or unreadable SwiftPM file"),
            "{err_xp:#}"
        );

        let ws_link = ws_dir.join("xcshareddata/swiftpm/Package.resolved");
        fs::remove_file(&ws_link).unwrap();
        std::os::unix::fs::symlink(&outside, &ws_link).unwrap();
        let stage_bad_ws = td.path().join("stage_bad_ws");
        fs::create_dir_all(&stage_bad_ws).unwrap();
        let err_ws = synthesize_delegate_workspace(
            Some(&ws_dir),
            &xp_dir,
            &xp_dir,
            "ExoticKit",
            &stage_bad_ws,
            Some(&repo),
            &[],
        )
        .expect_err("symlinked workspace Package.resolved must fail closed");
        assert!(
            format!("{err_ws:#}").contains("refusing unsafe or unreadable SwiftPM file"),
            "{err_ws:#}"
        );
    }
}

#[test]
fn standalone_nested_subproject_uses_root_xcodeproj_for_swiftpm_staging_and_cas_key() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let root_xp = repo.join("App.xcodeproj");
    let sub_xp = repo.join("Sub/Sub.xcodeproj");
    let root_spm = root_xp.join("project.xcworkspace/xcshareddata/swiftpm");
    let sub_spm = sub_xp.join("project.xcworkspace/xcshareddata/swiftpm");
    fs::create_dir_all(root_spm.join("configuration")).unwrap();
    fs::create_dir_all(sub_spm.join("configuration")).unwrap();
    fs::write(root_xp.join("project.pbxproj"), "// root\n").unwrap();
    fs::write(sub_xp.join("project.pbxproj"), "// sub\n").unwrap();

    let root_resolved =
        r#"{"pins":[{"identity":"root-pin","state":{"version":"1.0.0"}}],"version":2}"#;
    let stale_sub_resolved =
        r#"{"pins":[{"identity":"stale-sub","state":{"version":"9.9.9"}}],"version":2}"#;
    fs::write(root_spm.join("Package.resolved"), root_resolved).unwrap();
    fs::write(sub_spm.join("Package.resolved"), stale_sub_resolved).unwrap();

    // 1. Staging in standalone mode (`workspace_path == None`) MUST read SwiftPM metadata from
    //    `root_xcodeproj` (`App.xcodeproj`), while keeping `<FileRef>` and `<BuildableReference>`
    //    pointing at the target's nested `owning_xcodeproj` (`Sub/Sub.xcodeproj`).
    let stage = td.path().join("stage");
    fs::create_dir_all(&stage).unwrap();
    let (ws_out, scheme_name) =
        synthesize_delegate_workspace(None, &root_xp, &sub_xp, "SubKit", &stage, Some(&repo), &[])
            .unwrap();
    assert_eq!(
        fs::read_to_string(ws_out.join("xcshareddata/swiftpm/Package.resolved")).unwrap(),
        root_resolved,
        "standalone nested subproject delegation must stage Package.resolved from root .xcodeproj"
    );
    let canon_sub = fs::canonicalize(&sub_xp).unwrap();
    let ws_data = fs::read_to_string(ws_out.join("contents.xcworkspacedata")).unwrap();
    assert!(
        ws_data.contains(&format!("absolute:{}", canon_sub.display())),
        "workspace FileRef must still reference owning subproject:\n{ws_data}"
    );
    let scheme_xml = fs::read_to_string(
        ws_out
            .join("xcshareddata/xcschemes")
            .join(format!("{scheme_name}.xcscheme")),
    )
    .unwrap();
    assert!(
        scheme_xml.contains(&format!(
            "ReferencedContainer = \"absolute:{}\"",
            canon_sub.display()
        )),
        "BuildableReference must still reference owning subproject:\n{scheme_xml}"
    );

    // 2. CAS key in standalone mode MUST hash `root_xcodeproj`'s `Package.resolved` and MUST NOT
    //    be affected by mutations to a nested subproject's stale `Package.resolved`.
    let cas = td.path().join("cas");
    let mc = td.path().join("mc");
    fs::create_dir_all(&cas).unwrap();
    fs::create_dir_all(&mc).unwrap();
    let tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);

    let mut target = sample_target("SUB_ID", "SubKit", "com.apple.product-type.framework");
    target
        .build_settings
        .insert("PROJECT_FILE_PATH".into(), sub_xp.display().to_string());
    let proj = PbxProject {
        source_root: repo.clone(),
        pbxproj_path: root_xp.join("project.pbxproj"),
        local_spm_packages: Vec::new(),
        remote_spm_packages: Vec::new(),
        targets: vec![target.clone()],
        unsupported_inputs: Vec::new(),
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        cocoapods_pods_root: None,
        available_configurations: Vec::new(),
        test_target_ids: BTreeMap::new(),
    };
    let empty_extra = BTreeMap::new();
    let empty_env = BTreeMap::new();
    let built = BTreeMap::new();
    let compute_key = || {
        let stat_cache = StatHashCache::load(&cas);
        let hdr_cache = Mutex::new(BTreeMap::new());
        let counters = CasCounters::default();
        let ctx = DirectBuildCtx {
            tc: &tc,
            tc_domain: None,
            cache_dir: &cas,
            global_cache_dir: None,
            shared_module_cache: &mc,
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
        compute_hybrid_delegate_cache_key(
            &target,
            &proj,
            "Debug",
            "arm64",
            "17.0",
            &empty_extra,
            &empty_env,
            None,
            &built,
            &ctx,
        )
        .unwrap()
    };

    let k1 = compute_key();
    fs::write(
        sub_spm.join("Package.resolved"),
        r#"{"pins":[{"identity":"stale-sub-v2"}],"version":2}"#,
    )
    .unwrap();
    assert_eq!(
        k1,
        compute_key(),
        "nested subproject's stale Package.resolved must not affect standalone CAS key"
    );
    fs::write(
        root_spm.join("Package.resolved"),
        r#"{"pins":[{"identity":"root-pin","state":{"version":"1.0.1"}}],"version":2}"#,
    )
    .unwrap();
    assert_ne!(
        k1,
        compute_key(),
        "root .xcodeproj's Package.resolved must invalidate standalone CAS key"
    );

    // 3. When root `.xcodeproj` has no `Package.resolved`, standalone staging MUST NOT fall back
    //    to the nested subproject's stale `Package.resolved`.
    fs::remove_file(root_spm.join("Package.resolved")).unwrap();
    let stage_no_root = td.path().join("stage_no_root");
    fs::create_dir_all(&stage_no_root).unwrap();
    let (ws_no_root, _) = synthesize_delegate_workspace(
        None,
        &root_xp,
        &sub_xp,
        "SubKit",
        &stage_no_root,
        Some(&repo),
        &[],
    )
    .unwrap();
    assert!(
        !ws_no_root
            .join("xcshareddata/swiftpm/Package.resolved")
            .exists(),
        "standalone nested subproject delegation must not fall back to subproject Package.resolved"
    );
}
