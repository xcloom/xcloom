use super::*;

fn minimal_proj_and_target(root: &Path) -> (PbxProject, ResolvedPbxTarget) {
    let target = ResolvedPbxTarget {
        id: "T_APP".into(),
        name: "Demo".into(),
        product_name: "Demo".into(),
        module_name: "Demo".into(),
        bundle_id: "io.xcloom.demo".into(),
        product_type: "com.apple.product-type.application".into(),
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
        dependency_target_ids: Vec::new(),
        dep_embed_subdirs: BTreeMap::new(),
        dep_keep_headers: Vec::new(),
        swift_package_products: Vec::new(),
        embedded_spm_products: Vec::new(),
        embedded_xcframeworks: Vec::new(),
        shell_script_phases: Vec::new(),
        settings_diagnostics: Vec::new(),
    };
    let proj = PbxProject {
        pbxproj_path: root.join("Demo.xcodeproj/project.pbxproj"),
        source_root: root.to_path_buf(),
        available_configurations: vec!["Debug".into()],
        targets: vec![target.clone()],
        local_spm_packages: Vec::new(),
        remote_spm_packages: Vec::new(),
        unsupported_inputs: Vec::new(),
        cocoapods_pods_root: None,
        sync_group_roots: Vec::new(),
        recursive_header_roots: Vec::new(),
        test_target_ids: BTreeMap::new(),
    };
    (proj, target)
}

#[cfg(unix)]
#[test]
fn trusted_scheme_actions_run_with_xcode_env_and_fail_closed_when_untrusted_or_nonzero() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("repo");
    let xp = root.join("Demo.xcodeproj");
    let scheme_dir = xp.join("xcshareddata/xcschemes");
    let work_dir = td.path().join("work");
    let products_dir = work_dir.join("Products/Debug-iphonesimulator");
    for d in [&scheme_dir, &products_dir] {
        fs::create_dir_all(d).unwrap();
    }
    let pre_marker = td.path().join("pre-env.txt");
    let post_marker = td.path().join("post-env.txt");
    let scheme_path = scheme_dir.join("Demo.xcscheme");
    fs::write(
            &scheme_path,
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction>
    <PreActions>
      <ExecutionAction ActionType="Xcode.IDEStandardExecutionActionsCore.ExecutionActionType.ShellScriptAction">
        <ActionContent title="Pre Gen" shellToInvoke="/bin/bash" scriptText="set -eu&#10;printf '%s|%s|%s|%s' &quot;$SRCROOT&quot; &quot;$TARGET_BUILD_DIR&quot; &quot;$CONFIGURATION&quot; &quot;$WRAPPER_NAME&quot; &gt; &quot;{}&quot;">
          <EnvironmentBuildable>
            <BuildableReference BlueprintIdentifier="T_APP" BuildableName="Demo.app" BlueprintName="Demo" ReferencedContainer="container:Demo.xcodeproj"/>
          </EnvironmentBuildable>
        </ActionContent>
      </ExecutionAction>
    </PreActions>
    <PostActions>
      <ExecutionAction ActionType="Xcode.IDEStandardExecutionActionsCore.ExecutionActionType.ShellScriptAction">
        <ActionContent title="Post Stamp" scriptText="printf '%s|%s' &quot;$ACTION&quot; &quot;$PLATFORM_NAME&quot; &gt; &quot;{}&quot;"/>
      </ExecutionAction>
    </PostActions>
  </BuildAction>
</Scheme>"#,
                pre_marker.display(),
                post_marker.display()
            ),
        )
        .unwrap();

    let actions = load_build_scheme_actions(Some(&scheme_path), Some(&root))
        .expect("must parse pre and post build shell actions");
    assert_eq!(actions.pre_actions.len(), 1);
    assert_eq!(actions.post_actions.len(), 1);
    assert_eq!(actions.pre_actions[0].shell_to_invoke, "/bin/bash");
    assert!(actions.pre_actions[0].script_text.contains('\n'));
    assert_eq!(
        actions.pre_actions[0]
            .environment_buildable
            .as_ref()
            .map(|b| b.blueprint_name.as_str()),
        Some("Demo")
    );

    let (proj, target) = minimal_proj_and_target(&root);
    let tc = crate::direct_macos::tests::synthetic_test_toolchain(td.path(), None);
    let empty_env = BTreeMap::new();

    // 1. Untrusted mode MUST refuse execution fail-closed.
    let untrusted_env = SchemeBuildActionEnv {
        scheme_name: "Demo",
        phase_label: "PreActions",
        proj: &proj,
        app_target: &target,
        resolved_project_path: &xp,
        products_dir: &products_dir,
        work_dir: &work_dir,
        configuration: "Debug",
        is_archive: false,
        tc: &tc,
        script_env: &empty_env,
        source_packages_dirs: &[],
        trusted: false,
    };
    let err = run_trusted_scheme_build_actions(&actions.pre_actions, &untrusted_env)
        .expect_err("untrusted scheme action must fail closed");
    assert!(err.to_string().contains("untrusted"));
    assert!(!pre_marker.exists());

    // 2. Trusted mode runs pre & post actions with exact Xcode env vars.
    let trusted_pre = SchemeBuildActionEnv {
        trusted: true,
        ..untrusted_env
    };
    assert_eq!(
        run_trusted_scheme_build_actions(&actions.pre_actions, &trusted_pre).unwrap(),
        1
    );
    assert_eq!(
        fs::read_to_string(&pre_marker).unwrap(),
        format!(
            "{}|{}|Debug|Demo.app",
            root.display(),
            products_dir.display()
        )
    );

    let trusted_post = SchemeBuildActionEnv {
        phase_label: "PostActions",
        ..trusted_pre
    };
    assert_eq!(
        run_trusted_scheme_build_actions(&actions.post_actions, &trusted_post).unwrap(),
        1
    );
    assert_eq!(
        fs::read_to_string(&post_marker).unwrap(),
        "build|iphonesimulator"
    );

    // 3. Non-zero exit fails closed.
    let failing = vec![SchemeExecutionAction {
        owner: "BuildAction",
        post: false,
        action_type: SchemeExecutionAction::SHELL_SCRIPT.to_string(),
        title: "Bad".into(),
        script_text: "echo boom >&2; exit 42".into(),
        shell_to_invoke: String::new(),
        environment_buildable: None,
    }];
    let fail_err = run_trusted_scheme_build_actions(&failing, &trusted_pre)
        .expect_err("non-zero scheme action must fail closed");
    assert!(fail_err.to_string().contains("boom"));
}

#[test]
fn quick_resolve_scheme_has_build_actions_covers_workspace_auto_discovery_and_scheme_use_none() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("repo");
    let ws_dir = root.join("App.xcworkspace");
    let xp_dir = root.join("App.xcodeproj");
    let scheme_dir = xp_dir.join("xcshareddata/xcschemes");
    fs::create_dir_all(&ws_dir).unwrap();
    fs::create_dir_all(&scheme_dir).unwrap();
    fs::write(
        ws_dir.join("contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version="1.0">
   <FileRef location="group:App.xcodeproj"/>
</Workspace>"#,
    )
    .unwrap();
    fs::write(
            scheme_dir.join("App.xcscheme"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction>
    <PreActions>
      <ExecutionAction ActionType="Xcode.IDEStandardExecutionActionsCore.ExecutionActionType.ShellScriptAction">
        <ActionContent title="Pre" scriptText="echo hi"/>
      </ExecutionAction>
    </PreActions>
  </BuildAction>
</Scheme>"#,
        )
        .unwrap();

    let mut opts =
        MacosDirectBuildOptions::new(&ws_dir, td.path().join("work"), td.path().join("cache"));
    opts.workspace_confine_root = Some(root.clone());
    opts.scheme_or_target = None;
    opts.scheme_use = Some(crate::xcscheme::SchemeUse::Build);
    assert!(
        quick_resolve_scheme_has_build_actions(&opts),
        "workspace auto-discovered scheme with BuildAction PreActions must bypass receipt"
    );

    opts.scheme_use = None;
    assert!(
        !quick_resolve_scheme_has_build_actions(&opts),
        "scheme_use=None (e.g. test host app build) must not treat app scheme as active"
    );
}
