use super::*;

fn write_scheme(proj: &Path, name: &str, xml: &str) {
    let dir = proj.join("xcshareddata/xcschemes");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(format!("{name}.xcscheme")), xml).unwrap();
}

fn app_scheme_xml(
    blueprint: &str,
    buildable: &str,
    launch_cfg: &str,
    test_cfg: &str,
    archive_cfg: &str,
) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction parallelizeBuildables="YES">
    <BuildActionEntries>
      <BuildActionEntry buildForRunning="YES" buildForArchiving="YES">
        <BuildableReference BlueprintName="{blueprint}" BuildableName="{buildable}" ReferencedContainer="container:App.xcodeproj"/>
      </BuildActionEntry>
    </BuildActionEntries>
  </BuildAction>
  <TestAction buildConfiguration="{test_cfg}" />
  <LaunchAction buildConfiguration="{launch_cfg}">
    <BuildableProductRunnable>
      <BuildableReference BlueprintName="{blueprint}" BuildableName="{buildable}" ReferencedContainer="container:App.xcodeproj"/>
    </BuildableProductRunnable>
  </LaunchAction>
  <ArchiveAction buildConfiguration="{archive_cfg}" />
</Scheme>"#
    )
}

fn appex_scheme_xml(ext_name: &str, host_bp: &str, host_app: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction parallelizeBuildables="YES">
    <BuildActionEntries>
      <BuildActionEntry buildForRunning="YES" buildForArchiving="YES">
        <BuildableReference BlueprintName="{ext_name}" BuildableName="{ext_name}.appex" ReferencedContainer="container:App.xcodeproj"/>
      </BuildActionEntry>
      <BuildActionEntry buildForRunning="YES" buildForArchiving="YES">
        <BuildableReference BlueprintName="{host_bp}" BuildableName="{host_app}" ReferencedContainer="container:App.xcodeproj"/>
      </BuildActionEntry>
    </BuildActionEntries>
  </BuildAction>
  <LaunchAction buildConfiguration="Debug">
    <BuildableProductRunnable>
      <BuildableReference BlueprintName="{host_bp}" BuildableName="{host_app}" ReferencedContainer="container:App.xcodeproj"/>
    </BuildableProductRunnable>
  </LaunchAction>
</Scheme>"#
    )
}

#[test]
fn scheme_discovery_excludes_pods_xcodeproj_and_deprioritizes_appex_schemes() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("demo-repo");

    // Pods.xcodeproj sits alphabetically before ZApp.xcodeproj and inside workspace members.
    let pods_proj = repo.join("Pods/Pods.xcodeproj");
    fs::create_dir_all(&pods_proj).unwrap();
    write_scheme(
        &pods_proj,
        "AAA-PodsHost",
        &app_scheme_xml(
            "AAA-PodsHost",
            "AAA-PodsHost.app",
            "Debug",
            "Debug",
            "Release",
        ),
    );
    let root_pods = repo.join("Pods.xcodeproj");
    fs::create_dir_all(&root_pods).unwrap();
    write_scheme(
        &root_pods,
        "AAAPods",
        &app_scheme_xml("AAAPods", "AAAPods.app", "Debug", "Debug", "Release"),
    );

    let app_proj = repo.join("ZApp.xcodeproj");
    fs::create_dir_all(&app_proj).unwrap();
    fs::write(app_proj.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();
    // Alphabetically first scheme is an `.appex` extension whose LaunchAction points to ZApp.app.
    write_scheme(
        &app_proj,
        "A_ShareSheet",
        &appex_scheme_xml("A_ShareSheet", "ZApp", "ZApp.app"),
    );
    write_scheme(
        &app_proj,
        "ZApp",
        &app_scheme_xml("ZApp", "ZApp.app", "Debug", "Debug", "Release"),
    );

    let (container, scheme) = discover_xcode_target(&repo, "").unwrap();
    assert_eq!(container, vec!["-project", "ZApp.xcodeproj"]);
    assert_eq!(
        scheme, "ZApp",
        "must exclude Pods.xcodeproj and never pick .appex scheme over host app"
    );
}

#[test]
fn scheme_discovery_applies_stem_and_platform_scoring() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("netnewswire");
    let proj = repo.join("NetNewsWire.xcodeproj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(proj.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();

    write_scheme(
        &proj,
        "NetNewsWire",
        &app_scheme_xml(
            "NetNewsWire",
            "NetNewsWire.app",
            "Debug",
            "Debug",
            "Release",
        ),
    );
    write_scheme(
        &proj,
        "NetNewsWire-iOS",
        &app_scheme_xml(
            "NetNewsWire-iOS",
            "NetNewsWire.app",
            "StagingDebug",
            "StagingTest",
            "AppStoreRelease",
        ),
    );
    write_scheme(
        &proj,
        "NetNewsWire-iOS-Beta",
        &app_scheme_xml(
            "NetNewsWire-iOS",
            "NetNewsWire.app",
            "BetaDebug",
            "BetaDebug",
            "BetaRelease",
        ),
    );
    write_scheme(
        &proj,
        "NetNewsWire Share Extension",
        &appex_scheme_xml(
            "NetNewsWire Share Extension",
            "NetNewsWire-iOS",
            "NetNewsWire.app",
        ),
    );

    let ios_res =
        discover_xcode_target_detailed(&repo, "", Some(ApplePlatform::Ios), None).unwrap();
    assert_eq!(ios_res.scheme, "NetNewsWire-iOS");
    assert_eq!(
        ios_res.build_configuration.for_mode("build"),
        Some("StagingDebug")
    );
    assert_eq!(
        ios_res.build_configuration.for_mode("test"),
        Some("StagingTest")
    );
    assert_eq!(
        ios_res.build_configuration.for_mode("archive"),
        Some("AppStoreRelease")
    );
    assert_eq!(
        ios_res.build_configuration.for_mode("testflight"),
        Some("AppStoreRelease")
    );

    let mac_res =
        discover_xcode_target_detailed(&repo, "", Some(ApplePlatform::MacOs), None).unwrap();
    assert_eq!(mac_res.scheme, "NetNewsWire");
    for (platform, expected) in [
        (ApplePlatform::MacOs, mac_res.scheme),
        (ApplePlatform::IosSimulator, ios_res.scheme),
    ] {
        assert_eq!(
            shared_test_scheme(&repo, "NetNewsWire.xcodeproj", platform),
            Some(expected)
        );
    }
}

#[test]
fn scheme_discovery_extracts_pbxproj_default_configuration_fallback() {
    let td = tempfile::tempdir().unwrap();
    let proj = td.path().join("CustomCfg.xcodeproj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(
        proj.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
  objects = {
    1000 /* PBXProject */ = {
      isa = PBXProject;
      buildConfigurationList = 2000 /* Build configuration list for PBXProject */;
    };
    2000 /* Build configuration list for PBXProject */ = {
      isa = XCConfigurationList;
      buildConfigurations = ( 3001, 3002 );
      defaultConfigurationIsVisible = 0;
      defaultConfigurationName = "Staging";
    };
    9000 /* Target config list */ = {
      isa = XCConfigurationList;
      defaultConfigurationName = "OtherConfig";
    };
    4000 /* CustomCfg */ = {
      isa = PBXNativeTarget;
      name = "CustomCfg";
      productType = "com.apple.product-type.application";
    };
  };
}
"#,
    )
    .unwrap();

    let detailed = discover_xcode_target_detailed(td.path(), "", None, None).unwrap();
    assert_eq!(detailed.scheme, "CustomCfg");
    assert_eq!(
        detailed.build_configuration.pbxproj_default.as_deref(),
        Some("Staging")
    );
    assert_eq!(
        detailed.build_configuration.for_mode("build"),
        Some("Staging")
    );
    assert_eq!(
        detailed.build_configuration.for_mode("archive"),
        Some("Staging")
    );
}

#[test]
fn select_for_local_mode_does_not_override_debug_build_from_library_scheme_archive_or_pbxproj_release(
) {
    let library_scheme = DiscoveredSchemeConfig {
        launch: None,
        test: Some("Debug".into()),
        archive: Some("Release".into()),
        profile: Some("Release".into()),
        analyze: Some("Debug".into()),
        pbxproj_default: Some("Release".into()),
    };
    assert_eq!(
            library_scheme.select_for_local_mode("build"),
            None,
            "library scheme without LaunchAction must not override Debug build default with pbxproj Release"
        );
    assert_eq!(
        library_scheme.select_for_local_mode("archive"),
        Some("Release")
    );
    assert_eq!(library_scheme.select_for_local_mode("test"), Some("Debug"));

    let custom_pbx_default = DiscoveredSchemeConfig {
        launch: None,
        archive: Some("Release".into()),
        pbxproj_default: Some("Debug-QA".into()),
        ..DiscoveredSchemeConfig::default()
    };
    assert_eq!(
        custom_pbx_default.select_for_local_mode("build"),
        Some("Debug-QA")
    );

    let explicit_launch_release = DiscoveredSchemeConfig {
        launch: Some("Release".into()),
        pbxproj_default: Some("Release".into()),
        ..DiscoveredSchemeConfig::default()
    };
    assert_eq!(
        explicit_launch_release.select_for_local_mode("build"),
        Some("Release")
    );
}

#[cfg(unix)]
#[test]
fn scheme_discovery_uses_bounded_confined_reader_for_symlinks_oversized_non_utf8_and_out_of_root() {
    use std::os::unix::fs::symlink;
    use std::time::Duration;
    use xcloom_direct::xcscheme::MAX_SCHEME_FILE_BYTES;
    use xcloom_test_support::{hang_guard, mkfifo};

    let td = tempfile::tempdir().unwrap();
    let src_dir = td.path().join("repo");
    let outside = td.path().join("outside");
    fs::create_dir_all(outside.join("xcshareddata/xcschemes")).unwrap();

    // Valid workspace + member project inside src_dir.
    let ws = src_dir.join("App.xcworkspace");
    let member = src_dir.join("Member.xcodeproj");
    let escaped_proj = src_dir.join("Escaped.xcodeproj");
    fs::create_dir_all(ws.join("xcshareddata/xcschemes")).unwrap();
    fs::create_dir_all(member.join("xcshareddata/xcschemes")).unwrap();
    fs::create_dir_all(&escaped_proj).unwrap();
    fs::write(
        ws.join("contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version = "1.0">
   <FileRef location = "group:Member.xcodeproj"></FileRef>
   <FileRef location = "group:Escaped.xcodeproj"></FileRef>
</Workspace>
"#,
    )
    .unwrap();
    fs::write(member.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();
    fs::write(escaped_proj.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();

    // 1. Valid in-root scheme in workspace member parses normally.
    write_scheme(
        &member,
        "ValidApp",
        &app_scheme_xml(
            "ValidApp",
            "ValidApp.app",
            "CustomStage",
            "CustomTest",
            "CustomArchive",
        ),
    );

    let sdir = ws.join("xcshareddata/xcschemes");

    // 2. Symlinked `.xcscheme` pointing to an IN-ROOT regular file must NOT be parsed
    //    (proving leaf-symlink rejection independently of out-of-root confinement).
    let target_xml = src_dir.join("in_root_target.xcscheme");
    fs::write(
        &target_xml,
        app_scheme_xml(
            "LeakedApp",
            "LeakedApp.app",
            "LeakedCfg",
            "LeakedTest",
            "LeakedArchive",
        ),
    )
    .unwrap();
    symlink(&target_xml, sdir.join("Symlinked.xcscheme")).unwrap();

    // 3. Oversized (> MAX_SCHEME_FILE_BYTES) `.xcscheme` must NOT be read/parsed.
    let oversized = format!(
        "{}{}",
        app_scheme_xml("HugeApp", "HugeApp.app", "HugeCfg", "HugeTest", "HugeArch"),
        " ".repeat((MAX_SCHEME_FILE_BYTES as usize) + 1)
    );
    fs::write(sdir.join("Oversized.xcscheme"), oversized).unwrap();

    // 4. Non-UTF-8 `.xcscheme` must be handled cleanly without panicking.
    fs::write(sdir.join("NonUtf8.xcscheme"), [0xff, 0xfe, 0x00]).unwrap();

    // 5. FIFO `.xcscheme` must NOT block discovery.
    let fifo = sdir.join("Fifo.xcscheme");
    mkfifo(&fifo);

    // 6. Regular file outside src_dir reached through a symlinked `xcshareddata/` dir.
    fs::write(
        outside.join("xcshareddata/xcschemes/Escaped.xcscheme"),
        app_scheme_xml(
            "EscapedApp",
            "EscapedApp.app",
            "EscapedCfg",
            "EscapedTest",
            "EscapedArch",
        ),
    )
    .unwrap();
    symlink(
        outside.join("xcshareddata"),
        escaped_proj.join("xcshareddata"),
    )
    .unwrap();

    let args = vec!["-workspace".to_string(), "App.xcworkspace".to_string()];
    let (sd, ca) = (src_dir.clone(), args.clone());
    let cands = hang_guard(
        Duration::from_secs(30),
        "collect_on_disk_scheme_candidates on FIFO .xcscheme",
        move || collect_on_disk_scheme_candidates(&sd, &ca),
    );

    let by_name = |name: &str| {
        cands
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("missing candidate {name} in {cands:?}"))
    };

    let valid = by_name("ValidApp");
    assert!(valid.has_xml);
    assert!(valid.is_primary_app);
    assert_eq!(valid.primary_blueprint.as_deref(), Some("ValidApp"));
    assert_eq!(
        valid.build_configuration.launch.as_deref(),
        Some("CustomStage")
    );

    for refused in ["Symlinked", "Oversized", "NonUtf8", "Fifo", "Escaped"] {
        let cand = by_name(refused);
        assert!(
            !cand.has_xml && !cand.is_primary_app && cand.primary_blueprint.is_none(),
            "{refused} must fall back to name-only SchemeCandidate: {cand:?}"
        );
        assert_eq!(
            cand.build_configuration.launch, None,
            "{refused} must not expose target XML buildConfiguration: {cand:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn scheme_discovery_pbxproj_and_workspace_readers_refuse_fifo_symlink_oversized_and_out_of_root() {
    use std::os::unix::fs::symlink;
    use std::time::Duration;
    use xcloom_direct::MAX_PBXPROJ_BYTES;
    use xcloom_test_support::{hang_guard, mkfifo};

    let sample_pbx = |cfg: &str, app_name: &str| {
        format!(
            r#"// !$*UTF8*$!
{{
  objects = {{
    1000 = {{
      isa = PBXProject;
      buildConfigurationList = 2000;
    }};
    2000 = {{
      isa = XCConfigurationList;
      defaultConfigurationName = "{cfg}";
    }};
    3000 = {{
      isa = PBXNativeTarget;
      name = "{app_name}";
      productType = "com.apple.product-type.application";
    }};
  }};
}}
"#
        )
    };

    let td = tempfile::tempdir().unwrap();
    let src_dir = td.path().join("repo");
    let outside = td.path().join("outside");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&outside).unwrap();

    // 1. Valid normal `project.pbxproj` extracts defaultConfigurationName and app target.
    let valid_proj = src_dir.join("Valid.xcodeproj");
    fs::create_dir_all(&valid_proj).unwrap();
    fs::write(
        valid_proj.join("project.pbxproj"),
        sample_pbx("ValidStage", "ValidTarget"),
    )
    .unwrap();
    let valid_args = vec!["-project".to_string(), "Valid.xcodeproj".to_string()];
    let valid_cands = collect_on_disk_scheme_candidates(&src_dir, &valid_args);
    assert_eq!(valid_cands.len(), 1);
    assert_eq!(valid_cands[0].name, "ValidTarget");
    assert_eq!(
        valid_cands[0]
            .build_configuration
            .pbxproj_default
            .as_deref(),
        Some("ValidStage")
    );
    let valid_cfg = discover_scheme_build_configuration(&src_dir, &valid_args, "Missing");
    assert_eq!(valid_cfg.pbxproj_default.as_deref(), Some("ValidStage"));

    // 2. FIFO `project.pbxproj` must never block in either scheme discovery or config lookup.
    let fifo_proj = src_dir.join("Fifo.xcodeproj");
    fs::create_dir_all(&fifo_proj).unwrap();
    mkfifo(&fifo_proj.join("project.pbxproj"));
    let fifo_args = vec!["-project".to_string(), "Fifo.xcodeproj".to_string()];

    let (sd, fa) = (src_dir.clone(), fifo_args.clone());
    let fifo_cands = hang_guard(
        Duration::from_secs(30),
        "collect_on_disk_scheme_candidates on FIFO project.pbxproj",
        move || collect_on_disk_scheme_candidates(&sd, &fa),
    );
    assert!(fifo_cands.is_empty(), "{fifo_cands:?}");

    let (sd2, fa2) = (src_dir.clone(), fifo_args.clone());
    let fifo_cfg = hang_guard(
        Duration::from_secs(30),
        "discover_scheme_build_configuration on FIFO project.pbxproj",
        move || discover_scheme_build_configuration(&sd2, &fa2, "Missing"),
    );
    assert_eq!(fifo_cfg.pbxproj_default, None);

    // 3. In-root leaf symlink at `project.pbxproj` must not be read or expose target metadata.
    let sym_proj = src_dir.join("Sym.xcodeproj");
    fs::create_dir_all(&sym_proj).unwrap();
    symlink(
        valid_proj.join("project.pbxproj"),
        sym_proj.join("project.pbxproj"),
    )
    .unwrap();
    let sym_args = vec!["-project".to_string(), "Sym.xcodeproj".to_string()];
    assert!(collect_on_disk_scheme_candidates(&src_dir, &sym_args).is_empty());
    assert_eq!(
        discover_scheme_build_configuration(&src_dir, &sym_args, "Missing").pbxproj_default,
        None
    );

    // 4. Oversized (> MAX_PBXPROJ_BYTES) sparse `project.pbxproj` must be skipped cleanly.
    let big_proj = src_dir.join("Big.xcodeproj");
    fs::create_dir_all(&big_proj).unwrap();
    fs::File::create(big_proj.join("project.pbxproj"))
        .unwrap()
        .set_len((MAX_PBXPROJ_BYTES as u64) + 1)
        .unwrap();
    let big_args = vec!["-project".to_string(), "Big.xcodeproj".to_string()];
    assert!(collect_on_disk_scheme_candidates(&src_dir, &big_args).is_empty());
    assert_eq!(
        discover_scheme_build_configuration(&src_dir, &big_args, "Missing").pbxproj_default,
        None
    );

    // 5. Out-of-root `project.pbxproj` reached via symlinked `.xcodeproj` must not be read.
    let ext_proj = outside.join("Ext.xcodeproj");
    fs::create_dir_all(&ext_proj).unwrap();
    fs::write(
        ext_proj.join("project.pbxproj"),
        sample_pbx("LeakedStage", "LeakedApp"),
    )
    .unwrap();
    symlink(&ext_proj, src_dir.join("Escaped.xcodeproj")).unwrap();
    let esc_args = vec!["-project".to_string(), "Escaped.xcodeproj".to_string()];
    assert!(collect_on_disk_scheme_candidates(&src_dir, &esc_args).is_empty());
    assert_eq!(
        discover_scheme_build_configuration(&src_dir, &esc_args, "Missing").pbxproj_default,
        None
    );

    // 6. Non-UTF-8 `project.pbxproj` must be skipped cleanly without panicking.
    let utf8_proj = src_dir.join("BadUtf8.xcodeproj");
    fs::create_dir_all(&utf8_proj).unwrap();
    fs::write(utf8_proj.join("project.pbxproj"), [0xff, 0xfe, 0x00]).unwrap();
    let utf8_args = vec!["-project".to_string(), "BadUtf8.xcodeproj".to_string()];
    assert!(collect_on_disk_scheme_candidates(&src_dir, &utf8_args).is_empty());

    // 7. FIFO `contents.xcworkspacedata` must never block workspace scheme discovery.
    let fifo_ws = src_dir.join("FifoWs.xcworkspace");
    fs::create_dir_all(&fifo_ws).unwrap();
    mkfifo(&fifo_ws.join("contents.xcworkspacedata"));
    let ws_args = vec!["-workspace".to_string(), "FifoWs.xcworkspace".to_string()];
    let (sd3, wa3) = (src_dir.clone(), ws_args.clone());
    let ws_cands = hang_guard(
        Duration::from_secs(30),
        "collect_on_disk_scheme_candidates on FIFO contents.xcworkspacedata",
        move || collect_on_disk_scheme_candidates(&sd3, &wa3),
    );
    // Sibling `Valid.xcodeproj` is still discovered cleanly after the FIFO workspace fails.
    assert!(
        ws_cands.iter().any(|c| c.name == "ValidTarget"),
        "expected sibling ValidTarget to remain discoverable: {ws_cands:?}"
    );

    // 8. Symlinked subdir `src_dir/ios -> outside` containing `App.xcworkspace` must NOT
    //    escape `src_dir` to read `/outside/App.xcworkspace/contents.xcworkspacedata`,
    //    member projects, or workspace/member schemes.
    let ext_ws = outside.join("App.xcworkspace");
    fs::create_dir_all(ext_ws.join("xcshareddata/xcschemes")).unwrap();
    fs::write(
        ext_ws.join("contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version="1.0">
   <FileRef location="group:Ext.xcodeproj"></FileRef>
</Workspace>
"#,
    )
    .unwrap();
    write_scheme(
        &ext_ws,
        "LeakedWsScheme",
        &app_scheme_xml(
            "LeakedApp",
            "LeakedApp.app",
            "LeakedStage",
            "LeakedTest",
            "LeakedArchive",
        ),
    );
    write_scheme(
        &ext_proj,
        "LeakedProjScheme",
        &app_scheme_xml(
            "LeakedApp",
            "LeakedApp.app",
            "LeakedStage",
            "LeakedTest",
            "LeakedArchive",
        ),
    );
    symlink(&outside, src_dir.join("ios")).unwrap();
    let esc_ws_args = vec!["-workspace".to_string(), "ios/App.xcworkspace".to_string()];
    let esc_ws_cands = collect_on_disk_scheme_candidates(&src_dir, &esc_ws_args);
    assert!(
            esc_ws_cands.is_empty(),
            "symlinked ios/ subdir escaping src_dir must not discover external workspace or schemes: {esc_ws_cands:?}"
        );
    assert_eq!(
        discover_scheme_build_configuration(&src_dir, &esc_ws_args, "Missing").pbxproj_default,
        None
    );

    // 9. Symlinked sibling `EvilSibling.xcodeproj -> outside/EvilSibling.xcodeproj` next to
    //    a real in-root `Empty.xcworkspace` must NOT leak external schemes or `project.pbxproj`.
    let sibling_src = td.path().join("sibling_repo");
    let sibling_ws = sibling_src.join("Empty.xcworkspace");
    let ext_sibling = outside.join("EvilSibling.xcodeproj");
    fs::create_dir_all(&sibling_ws).unwrap();
    fs::create_dir_all(ext_sibling.join("xcshareddata/xcschemes")).unwrap();
    fs::write(
        sibling_ws.join("contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version="1.0">
</Workspace>
"#,
    )
    .unwrap();
    fs::write(
        ext_sibling.join("project.pbxproj"),
        sample_pbx("EvilStage", "EvilApp"),
    )
    .unwrap();
    write_scheme(
        &ext_sibling,
        "EvilSiblingScheme",
        &app_scheme_xml(
            "EvilApp",
            "EvilApp.app",
            "EvilStage",
            "EvilTest",
            "EvilArchive",
        ),
    );
    symlink(&ext_sibling, sibling_src.join("EvilSibling.xcodeproj")).unwrap();
    let sib_args = vec!["-workspace".to_string(), "Empty.xcworkspace".to_string()];
    let sib_cands = collect_on_disk_scheme_candidates(&sibling_src, &sib_args);
    assert!(
            sib_cands.is_empty(),
            "symlinked sibling .xcodeproj escaping src_dir must not leak schemes or targets: {sib_cands:?}"
        );
    assert_eq!(
        discover_scheme_build_configuration(&sibling_src, &sib_args, "Missing").pbxproj_default,
        None
    );
}

#[test]
fn configured_test_container_wins_over_alphabetical_discovery() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().canonicalize().unwrap();
    for (name, config) in [("Alpha", "A"), ("Ledger", "B")] {
        let project = root.join(format!("{name}.xcodeproj"));
        write_scheme(
            &project,
            "Shared",
            &app_scheme_xml(name, "Shared.app", config, config, config),
        );
    }
    let mut cfg = XCLoomRepoConfig {
        project: "Ledger.xcodeproj".into(),
        ..Default::default()
    };
    for hint in ["", "Shared"] {
        let target =
            discover_test_target(&root, Some(&cfg), hint, ApplePlatform::MacOs, None).unwrap();
        assert_eq!(target.container_args, ["-project", "Ledger.xcodeproj"]);
        assert_eq!(target.scheme, "Shared");
        assert_eq!(target.build_configuration.test.as_deref(), Some("B"));
    }
    cfg.project = "./Ledger.xcodeproj".into();
    let target =
        discover_test_target(&root, Some(&cfg), "Shared", ApplePlatform::MacOs, None).unwrap();
    assert_eq!(target.build_configuration.test.as_deref(), Some("B"));
    cfg.workspace = "Missing.xcworkspace".into();
    assert!(discover_test_target(&root, Some(&cfg), "Shared", ApplePlatform::MacOs, None).is_err());
    let workspace = root.join(&cfg.workspace);
    write_scheme(
        &workspace,
        "Shared",
        &app_scheme_xml("Shared", "Shared.app", "W", "W", "W"),
    );
    let target =
        discover_test_target(&root, Some(&cfg), "Shared", ApplePlatform::MacOs, None).unwrap();
    assert_eq!(target.container_args, ["-workspace", "Missing.xcworkspace"]);
    assert_eq!(target.build_configuration.test.as_deref(), Some("W"));
}

#[test]
fn shared_test_scheme_keeps_plan_only_members_and_excludes_siblings() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path();
    let member = repo.join("Member.xcodeproj");
    let sibling = repo.join("Unrelated.xcodeproj");
    let ws = repo.join("App.xcworkspace");
    for path in [&member, &sibling] {
        fs::create_dir_all(path).unwrap();
        fs::write(path.join("project.pbxproj"), "{}").unwrap();
    }
    fs::create_dir_all(&ws).unwrap();
    fs::write(
        ws.join("contents.xcworkspacedata"),
        r#"<Workspace version="1.0"><FileRef location="group:Member.xcodeproj"/></Workspace>"#,
    )
    .unwrap();
    write_scheme(
        &sibling,
        "App",
        &app_scheme_xml("App", "App.app", "Debug", "Debug", "Release"),
    );
    let selected = || shared_test_scheme(repo, "App.xcworkspace", ApplePlatform::MacOs);
    assert_eq!(selected(), None);
    for action in [
        "<Testables/>",
        r#"<TestPlans><TestPlanReference reference="container:Suite.xctestplan"/></TestPlans>"#,
    ] {
        write_scheme(
            &member,
            "Suite",
            &format!("<Scheme><TestAction>{action}</TestAction></Scheme>"),
        );
        assert_eq!(selected().as_deref(), Some("Suite"));
    }
}
