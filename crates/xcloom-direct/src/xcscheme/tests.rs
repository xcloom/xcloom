use super::*;
use crate::xcworkspace::parse_xcworkspace;

#[test]
fn framework_before_app_in_build_action_prefers_launch_runnable_and_app_buildable() {
    let xml_with_launch = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "1600" version = "1.7">
   <BuildAction parallelizeBuildables = "YES" buildImplicitDependencies = "YES">
      <BuildActionEntries>
         <BuildActionEntry buildForTesting = "YES" buildForRunning = "YES" buildForProfiling = "YES" buildForArchiving = "YES" buildForAnalyzing = "YES">
            <BuildableReference
               BuildableIdentifier = "primary"
               BlueprintIdentifier = "FW001"
               BuildableName = "CoreFramework.framework"
               BlueprintName = "CoreFramework"
               ReferencedContainer = "container:Demo.xcodeproj">
            </BuildableReference>
         </BuildActionEntry>
         <BuildActionEntry buildForTesting = "YES" buildForRunning = "YES" buildForProfiling = "YES" buildForArchiving = "YES" buildForAnalyzing = "YES">
            <BuildableReference
               BuildableIdentifier = "primary"
               BlueprintIdentifier = "APP001"
               BuildableName = "MyApp.app"
               BlueprintName = "MyApp"
               ReferencedContainer = "container:Demo.xcodeproj">
            </BuildableReference>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
   <LaunchAction buildConfiguration = "Debug">
      <BuildableProductRunnable runnableDebuggingMode = "0">
         <BuildableReference
            BuildableIdentifier = "primary"
            BlueprintIdentifier = "APP001"
            BuildableName = "MyApp.app"
            BlueprintName = "MyApp"
            ReferencedContainer = "container:Demo.xcodeproj">
         </BuildableReference>
      </BuildableProductRunnable>
   </LaunchAction>
</Scheme>"#;
    assert_eq!(
        resolve_scheme_primary_blueprint(xml_with_launch).as_deref(),
        Some("MyApp")
    );

    let xml_no_launch = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "1600" version = "1.7">
   <BuildAction parallelizeBuildables = "YES">
      <BuildActionEntries>
         <BuildActionEntry buildForTesting = "YES" buildForRunning = "YES" buildForArchiving = "YES">
            <BuildableReference
               BuildableName = "CoreFramework.framework"
               BlueprintName = "CoreFramework"
               ReferencedContainer = "container:Demo.xcodeproj">
            </BuildableReference>
         </BuildActionEntry>
         <BuildActionEntry buildForTesting = "YES" buildForRunning = "YES" buildForArchiving = "YES">
            <BuildableReference
               BuildableName = "MyApp.app"
               BlueprintName = "MyApp"
               ReferencedContainer = "container:Demo.xcodeproj">
            </BuildableReference>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
</Scheme>"#;
    assert_eq!(
        resolve_scheme_primary_blueprint(xml_no_launch).as_deref(),
        Some("MyApp")
    );

    let td = tempfile::tempdir().unwrap();
    let proj = td.path().join("Demo.xcodeproj");
    let sdir = proj.join("xcshareddata/xcschemes");
    fs::create_dir_all(&sdir).unwrap();
    fs::write(sdir.join("MyApp.xcscheme"), xml_with_launch).unwrap();
    assert_eq!(
        resolve_scheme_blueprint_name(&proj, "MyApp").as_deref(),
        Some("MyApp")
    );
}

#[test]
fn parses_testables_and_ignores_skipped_and_comments() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version = "1.7">
   <!-- <BuildableReference BlueprintName = "CommentedOutTarget" BuildableName = "Fake.app" /> -->
   <TestAction>
      <Testables>
         <TestableReference skipped = "YES">
            <BuildableReference BlueprintName = "SkippedTests" BuildableName = "SkippedTests.xctest" />
         </TestableReference>
         <TestableReference skipped = "NO">
            <BuildableReference BlueprintName = "UnitTests" BuildableName = "UnitTests.xctest" />
         </TestableReference>
         <TestableReference>
            <BuildableReference BlueprintName = "IntegrationTests" BuildableName = "IntegrationTests.xctest" />
         </TestableReference>
      </Testables>
   </TestAction>
</Scheme>"#;
    let td = tempfile::tempdir().unwrap();
    let proj = td.path().join("Demo.xcodeproj");
    let sdir = proj.join("xcshareddata/xcschemes");
    fs::create_dir_all(&sdir).unwrap();
    fs::write(sdir.join("Demo.xcscheme"), xml).unwrap();
    assert_eq!(
        resolve_scheme_testable_names(&proj, "Demo"),
        vec!["UnitTests".to_string(), "IntegrationTests".to_string()]
    );
}

#[test]
fn discovers_and_resolves_schemes_across_multi_xcodeproj_xcworkspace() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("MultiRepo");
    let ws = root.join("MultiProj.xcworkspace");
    let core_proj = root.join("Packages/CoreFeature/CoreFeature.xcodeproj");
    let app_proj = root.join("Apps/HostApp/HostApp.xcodeproj");
    fs::create_dir_all(ws.join("xcshareddata/xcschemes")).unwrap();
    fs::create_dir_all(core_proj.join("xcshareddata/xcschemes")).unwrap();
    fs::create_dir_all(app_proj.join("xcshareddata/xcschemes")).unwrap();

    fs::write(
        ws.join("contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version = "1.0">
   <Group location = "group:Packages" name = "Packages">
      <FileRef location = "group:CoreFeature/CoreFeature.xcodeproj"></FileRef>
   </Group>
   <FileRef location = "container:Apps/HostApp/HostApp.xcodeproj"></FileRef>
</Workspace>
"#,
    )
    .unwrap();

    // Framework scheme stored inside nested `CoreFeature.xcodeproj`
    fs::write(
        core_proj.join("xcshareddata/xcschemes/CoreFeature.xcscheme"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version = "1.7">
   <BuildAction>
      <BuildActionEntries>
         <BuildActionEntry buildForRunning = "YES">
            <BuildableReference
               BuildableName = "CoreFeature.framework"
               BlueprintName = "CoreFeature"
               ReferencedContainer = "container:CoreFeature.xcodeproj">
            </BuildableReference>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
</Scheme>"#,
    )
    .unwrap();

    // App scheme stored inside nested `HostApp.xcodeproj`
    fs::write(
        app_proj.join("xcshareddata/xcschemes/MemberHostScheme.xcscheme"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version = "1.7">
   <LaunchAction>
      <BuildableProductRunnable>
         <BuildableReference
            BuildableName = "HostApp.app"
            BlueprintName = "HostAppTarget"
            ReferencedContainer = "container:HostApp.xcodeproj">
         </BuildableReference>
      </BuildableProductRunnable>
   </LaunchAction>
</Scheme>"#,
    )
    .unwrap();

    // Workspace-level scheme referencing `Apps/HostApp/HostApp.xcodeproj`
    fs::write(
        ws.join("xcshareddata/xcschemes/WorkspaceRelease.xcscheme"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version = "1.7">
   <BuildAction>
      <BuildActionEntries>
         <BuildActionEntry buildForRunning = "YES" buildForArchiving = "YES">
            <BuildableReference
               BuildableName = "CoreFeature.framework"
               BlueprintName = "CoreFeature"
               ReferencedContainer = "container:Packages/CoreFeature/CoreFeature.xcodeproj">
            </BuildableReference>
         </BuildActionEntry>
         <BuildActionEntry buildForRunning = "YES" buildForArchiving = "YES">
            <BuildableReference
               BuildableName = "HostApp.app"
               BlueprintName = "HostAppTarget"
               ReferencedContainer = "container:Apps/HostApp/HostApp.xcodeproj">
            </BuildableReference>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
</Scheme>"#,
    )
    .unwrap();

    let discovered = discover_shared_schemes_in_container(
        &root,
        &[
            "-workspace".to_string(),
            "MultiProj.xcworkspace".to_string(),
        ],
    );
    assert_eq!(
        discovered,
        vec![
            "MemberHostScheme".to_string(),
            "WorkspaceRelease".to_string(),
            "CoreFeature".to_string(),
        ],
        "app schemes must sort ahead of framework schemes"
    );

    let parsed_ws = parse_xcworkspace(&ws).unwrap();
    let ws_res = resolve_workspace_scheme(&parsed_ws, "WorkspaceRelease").unwrap();
    assert_eq!(
        ws_res.primary_blueprint_name.as_deref(),
        Some("HostAppTarget")
    );
    assert_eq!(
        ws_res.primary_xcodeproj.as_deref(),
        Some(app_proj.as_path())
    );

    let member_res = resolve_workspace_scheme(&parsed_ws, "MemberHostScheme").unwrap();
    assert_eq!(
        member_res.primary_blueprint_name.as_deref(),
        Some("HostAppTarget")
    );
    assert_eq!(
        member_res.primary_xcodeproj.as_deref(),
        Some(app_proj.as_path())
    );
}

#[test]
fn resolves_storekit_configuration_from_launch_or_test_action_with_confinement() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("repo");
    let proj = root.join("Votive.xcodeproj");
    let schemes = proj.join("xcshareddata/xcschemes");
    let sk_dir = root.join("Votive");
    fs::create_dir_all(&schemes).unwrap();
    fs::create_dir_all(&sk_dir).unwrap();
    let sk_file = sk_dir.join("Votive.storekit");
    fs::write(&sk_file, r#"{"identifier":"TEST"}"#).unwrap();

    // 1. XcodeGen style: <TestAction shouldUseLaunchSchemeArgsEnv="YES"> inherits
    //    <LaunchAction><StoreKitConfigurationFileReference identifier="../../Votive/Votive.storekit">
    fs::write(
        schemes.join("Votive.xcscheme"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
   <TestAction shouldUseLaunchSchemeArgsEnv="YES">
   </TestAction>
   <LaunchAction>
      <StoreKitConfigurationFileReference
         identifier = "../../Votive/Votive.storekit">
      </StoreKitConfigurationFileReference>
   </LaunchAction>
</Scheme>"#,
    )
    .unwrap();
    let resolved = resolve_scheme_storekit_configuration(&proj, "Votive", Some(&root))
        .expect("should resolve LaunchAction StoreKit config via shouldUseLaunchSchemeArgsEnv");
    assert_eq!(resolved, fs::canonicalize(&sk_file).unwrap());

    // 2. When shouldUseLaunchSchemeArgsEnv="NO" and TestAction has no StoreKit ref -> None.
    fs::write(
        schemes.join("NoInherit.xcscheme"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
   <TestAction shouldUseLaunchSchemeArgsEnv="NO">
   </TestAction>
   <LaunchAction>
      <StoreKitConfigurationFileReference
         identifier = "../../Votive/Votive.storekit">
      </StoreKitConfigurationFileReference>
   </LaunchAction>
</Scheme>"#,
    )
    .unwrap();
    assert_eq!(
        resolve_scheme_storekit_configuration(&proj, "NoInherit", Some(&root)),
        None
    );

    // 3. Explicit TestAction StoreKitConfigurationFileReference overrides LaunchAction.
    let test_sk = sk_dir.join("TestOnly.storekit");
    fs::write(&test_sk, r#"{"identifier":"TEST_ONLY"}"#).unwrap();
    fs::write(
        schemes.join("TestOverride.xcscheme"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
   <TestAction shouldUseLaunchSchemeArgsEnv="NO">
      <StoreKitConfigurationFileReference
         identifier = "../../Votive/TestOnly.storekit">
      </StoreKitConfigurationFileReference>
   </TestAction>
   <LaunchAction>
      <StoreKitConfigurationFileReference
         identifier = "../../Votive/Votive.storekit">
      </StoreKitConfigurationFileReference>
   </LaunchAction>
</Scheme>"#,
    )
    .unwrap();
    assert_eq!(
        resolve_scheme_storekit_configuration(&proj, "TestOverride", Some(&root)),
        Some(fs::canonicalize(&test_sk).unwrap())
    );

    // 4. Path escaping confine_root is rejected.
    let outside = td.path().join("outside.storekit");
    fs::write(&outside, r#"{"identifier":"OUTSIDE"}"#).unwrap();
    fs::write(
        schemes.join("Escape.xcscheme"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
   <TestAction shouldUseLaunchSchemeArgsEnv="YES">
      <StoreKitConfigurationFileReference
         identifier = "../../../outside.storekit">
      </StoreKitConfigurationFileReference>
   </TestAction>
</Scheme>"#,
    )
    .unwrap();
    assert_eq!(
        resolve_scheme_storekit_configuration(&proj, "Escape", Some(&root)),
        None
    );
}

#[test]
fn xml_entities_in_xcscheme_attributes_are_not_double_unescaped() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
   <LaunchAction>
      <BuildableProductRunnable>
         <BuildableReference
            BuildableName = "A &amp;lt; B.app"
            BlueprintName = "A &amp;lt; B"
            ReferencedContainer = "container:Demo.xcodeproj">
         </BuildableReference>
      </BuildableProductRunnable>
   </LaunchAction>
</Scheme>"#;
    let parsed = parse_xcscheme_xml(xml);
    let runnable = parsed.launch_runnable.expect("launch runnable");
    assert_eq!(runnable.blueprint_name, "A &lt; B");
    assert_eq!(runnable.buildable_name, "A &lt; B.app");
}
