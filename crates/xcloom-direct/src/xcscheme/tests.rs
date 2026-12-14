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
        resolve_scheme_blueprint_name(&proj, "MyApp", None).as_deref(),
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
        resolve_scheme_testable_names(&proj, "Demo", None),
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

/// A-2: the parser records what the Direct guard needs: pre/post actions per owning action, test
/// plans, skipped and selected tests, and enabled Launch/Test environment and arguments.
#[test]
fn parses_scheme_actions_test_plans_selection_and_args_env() {
    let raw = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version = "1.7">
   <BuildAction>
      <PreActions>
         <ExecutionAction ActionType = "Xcode.IDEStandardExecutionActionsCore.ExecutionActionType.ShellScriptAction">
            <ActionContent title = "Generate Secrets" scriptText = "./gen.sh"></ActionContent>
         </ExecutionAction>
      </PreActions>
      <PostActions>
         <ExecutionAction ActionType = "Xcode.IDEStandardExecutionActionsCore.ExecutionActionType.SendEmailAction"/>
      </PostActions>
   </BuildAction>
   <TestAction buildConfiguration = "Debug" shouldUseLaunchSchemeArgsEnv = "NO">
      <PostActions>
         <ExecutionAction ActionType = "Xcode.IDEStandardExecutionActionsCore.ExecutionActionType.ShellScriptAction">
            <ActionContent title = "" scriptText = "echo done"></ActionContent>
         </ExecutionAction>
      </PostActions>
      <TestPlans>
         <TestPlanReference reference = "container:App.xctestplan" default = "YES"></TestPlanReference>
      </TestPlans>
      <Testables>
         <TestableReference skipped = "NO" useTestSelectionWhitelist = "YES">
            <BuildableReference BlueprintName = "AppTests" BuildableName = "AppTests.xctest"></BuildableReference>
            <SelectedTests><Test Identifier = "AppTests/testA()"></Test></SelectedTests>
         </TestableReference>
         <TestableReference skipped = "NO">
            <BuildableReference BlueprintName = "MoreTests" BuildableName = "MoreTests.xctest"></BuildableReference>
            <SkippedTests>
               <Test Identifier = "MoreTests/testSlow"></Test>
               <Test Identifier = "MoreTests/testFlaky"></Test>
            </SkippedTests>
         </TestableReference>
      </Testables>
      <EnvironmentVariables>
         <EnvironmentVariable key = "API_BASE" value = "https://staging" isEnabled = "YES"></EnvironmentVariable>
         <EnvironmentVariable key = "OFF" value = "1" isEnabled = "NO"></EnvironmentVariable>
      </EnvironmentVariables>
      <CommandLineArguments>
         <CommandLineArgument argument = "-UITesting" isEnabled = "YES"></CommandLineArgument>
      </CommandLineArguments>
   </TestAction>
   <LaunchAction>
      <PreActions>
         <ExecutionAction ActionType = "Xcode.IDEStandardExecutionActionsCore.ExecutionActionType.ShellScriptAction">
            <ActionContent title = "Launch Hook" scriptText = "true"></ActionContent>
         </ExecutionAction>
      </PreActions>
      <EnvironmentVariables>
         <EnvironmentVariable key = "OS_ACTIVITY_MODE" value = "disable" isEnabled = "YES"></EnvironmentVariable>
      </EnvironmentVariables>
   </LaunchAction>
</Scheme>
"#;
    let p = parse_xcscheme_xml(raw);
    let actions: Vec<(&str, bool, &str)> = p
        .execution_actions
        .iter()
        .map(|a| (a.owner, a.post, a.title.as_str()))
        .collect();
    assert_eq!(
        actions,
        [
            ("BuildAction", false, "Generate Secrets"),
            ("BuildAction", true, ""),
            ("TestAction", true, ""),
            ("LaunchAction", false, "Launch Hook"),
        ]
    );
    assert_eq!(
        p.execution_actions[1].action_type,
        SchemeExecutionAction::SEND_EMAIL
    );
    assert_eq!(p.test_plans, ["container:App.xctestplan"]);
    assert_eq!(p.test_plan_refs.len(), 1);
    assert!(p.test_plan_refs[0].is_default);
    assert_eq!(p.test_uses_launch_args_env, Some(false));
    assert_eq!(p.parse_error, None);
    assert_eq!(p.testables.len(), 2);
    assert!(p.testables[0].selection_is_allowlist);
    assert_eq!(p.testables[0].selected_tests, ["AppTests/testA()"]);
    assert_eq!(
        p.testables[1].skipped_tests,
        ["MoreTests/testSlow", "MoreTests/testFlaky"]
    );
    assert_eq!(p.test_args_env.environment, ["API_BASE"]);
    assert_eq!(
        p.test_args_env.environment_entries,
        [("API_BASE".to_string(), "https://staging".to_string())]
    );
    assert_eq!(p.test_args_env.arguments, ["-UITesting"]);
    assert_eq!(p.launch_args_env.environment, ["OS_ACTIVITY_MODE"]);
    assert_eq!(
        p.launch_args_env.environment_entries,
        [("OS_ACTIVITY_MODE".to_string(), "disable".to_string())]
    );
    // Without a plan the inline testables supply the target names.
    let mut inline = p.clone();
    inline.has_test_plans_element = false;
    inline.test_plan_refs.clear();
    inline.test_plans.clear();
    assert_eq!(
        testables_for_file(Path::new("App.xcscheme"), &inline, None),
        ["AppTests".to_string(), "MoreTests".to_string()]
    );

    let build = scheme_unsupported_inputs(&p, "App", SchemeUse::Build);
    let build: Vec<&str> = build.iter().map(|u| u.item.as_str()).collect();
    assert_eq!(
        build,
        [
            "scheme 'App' BuildAction pre-action 'Generate Secrets'",
            "scheme 'App' BuildAction post-action 'untitled'",
        ]
    );
    // XML-only `scheme_unsupported_inputs` has no on-disk file to resolve `.xctestplan`, so
    // `<TestPlans>` still fails closed here alongside pre/post shell actions, while `<SkippedTests>`,
    // `<SelectedTests>`, and valid `TestAction` env/args are natively supported.
    let test = scheme_unsupported_inputs(&p, "App", SchemeUse::Test);
    let test: Vec<(&str, &str)> = test
        .iter()
        .map(|u| (u.category.as_str(), u.item.as_str()))
        .collect();
    assert_eq!(
        test,
        [
            (
                "scheme-action",
                "scheme 'App' BuildAction pre-action 'Generate Secrets'"
            ),
            (
                "scheme-action",
                "scheme 'App' TestAction post-action 'untitled'"
            ),
            (
                "test-plan",
                "scheme 'App' tests with test plan 'App.xctestplan'"
            ),
        ]
    );
}

const SHELL_ACTION: &str =
    "Xcode.IDEStandardExecutionActionsCore.ExecutionActionType.ShellScriptAction";

fn shell_action(kind: &str, title: &str) -> String {
    format!(
        r#"<{kind}><ExecutionAction ActionType = "{SHELL_ACTION}"><ActionContent title = "{title}" scriptText = "true"></ActionContent></ExecutionAction></{kind}>"#
    )
}

fn guard_items(parsed: &ParsedXcscheme, use_: SchemeUse) -> Vec<String> {
    scheme_unsupported_inputs(parsed, "App", use_)
        .into_iter()
        .map(|u| format!("[{}] {}", u.category, u.item))
        .collect()
}

/// A-2 round 2: an archive runs the Build and Archive actions' pre- and post-actions, a build
/// only the Build action's, a test the Build and Test actions'. Each use reports exactly its own.
#[test]
fn scheme_guard_checks_the_actions_each_use_runs() {
    let raw = format!(
        r#"<Scheme version = "1.7">
<BuildAction>{}</BuildAction>
<TestAction shouldUseLaunchSchemeArgsEnv = "YES">{}</TestAction>
<LaunchAction>{}</LaunchAction>
<ArchiveAction buildConfiguration = "Release">{}{}</ArchiveAction>
</Scheme>"#,
        shell_action("PreActions", "Gen"),
        shell_action("PostActions", "Report"),
        shell_action("PreActions", "Launch"),
        shell_action("PreActions", "Stamp"),
        shell_action("PostActions", "Upload"),
    );
    let p = parse_xcscheme_xml(&raw);
    assert_eq!(p.parse_error, None);
    assert_eq!(
        guard_items(&p, SchemeUse::Build),
        ["[scheme-action] scheme 'App' BuildAction pre-action 'Gen'"]
    );
    assert_eq!(
        guard_items(&p, SchemeUse::Archive),
        [
            "[scheme-action] scheme 'App' BuildAction pre-action 'Gen'",
            "[scheme-action] scheme 'App' ArchiveAction pre-action 'Stamp'",
            "[scheme-action] scheme 'App' ArchiveAction post-action 'Upload'",
        ]
    );
    assert_eq!(
        guard_items(&p, SchemeUse::Test),
        [
            "[scheme-action] scheme 'App' BuildAction pre-action 'Gen'",
            "[scheme-action] scheme 'App' TestAction post-action 'Report'",
        ]
    );
}

/// A-2 round 2: a document the parser could not read to its end can hide actions after the
/// problem, so every use reports it as one `scheme-action` instead of trusting the prefix. The
/// error is recorded whichever way the document is broken, and a complete scheme records none.
#[test]
fn scheme_guard_fails_closed_on_incomplete_documents() {
    let pre = shell_action("PreActions", "Gen");
    let cases: Vec<(&str, String, &str)> = vec![
        (
            "unterminated attribute value",
            r#"<Scheme version = "1.7"><BuildAction parallelizeBuildables = "YES></BuildAction></Scheme>"#
                .to_string(),
            "malformed XML",
        ),
        (
            "truncated inside the Build action",
            format!(r#"<Scheme version = "1.7"><BuildAction>{pre}"#),
            "<BuildAction> is not closed",
        ),
        (
            "stray end tag swallowing an open action",
            r#"<Scheme version = "1.7"><BuildAction><PreActions></Scheme>"#.to_string(),
            "</Scheme> closes <PreActions>",
        ),
        (
            "root is not a scheme",
            format!(r#"<Workspace version = "1.0"><BuildAction>{pre}</BuildAction></Workspace>"#),
            "the root element is <Workspace>, not <Scheme>",
        ),
        ("no element at all", "not xml".to_string(), "there is no <Scheme> element"),
        ("empty file", String::new(), "there is no <Scheme> element"),
        (
            "two test actions",
            r#"<Scheme><TestAction shouldUseLaunchSchemeArgsEnv = "YES"></TestAction><TestAction shouldUseLaunchSchemeArgsEnv = "NO"></TestAction></Scheme>"#
                .to_string(),
            "more than one <TestAction>",
        ),
    ];
    for (label, raw, want) in cases {
        let p = parse_xcscheme_xml(&raw);
        let err = p
            .parse_error
            .as_deref()
            .unwrap_or_else(|| panic!("{label}: no parse error"));
        assert!(err.contains(want), "{label}: {err}");
        for use_ in [SchemeUse::Build, SchemeUse::Archive, SchemeUse::Test] {
            let items = scheme_unsupported_inputs(&p, "App", use_);
            assert_eq!(items.len(), 1, "{label} {use_:?}: {items:?}");
            assert_eq!(items[0].category, "scheme-action", "{label}");
            assert!(
                items[0]
                    .item
                    .starts_with("scheme 'App' could not be parsed: "),
                "{label}: {}",
                items[0].item
            );
        }
    }
    // Callers that only pick targets still get what was parsed before the problem.
    let truncated = parse_xcscheme_xml(
        r#"<Scheme><LaunchAction><BuildableProductRunnable><BuildableReference BlueprintName = "App" BuildableName = "App.app"></BuildableReference></BuildableProductRunnable></LaunchAction><TestAction"#,
    );
    assert!(truncated.parse_error.is_some());
    assert_eq!(
        select_primary_buildable(&truncated).map(|b| b.blueprint_name.as_str()),
        Some("App")
    );
}

/// A-2 round 2: `shouldUseLaunchSchemeArgsEnv` has one reading. `YES` gives the tests the Launch
/// action's arguments and environment, `NO` the Test action's, and an absent or unrecognised
/// value reports both sets, so neither is missed. The StoreKit fallback to the Launch action's
/// file reads the same field and still needs an explicit `YES`.
#[test]
fn test_args_env_source_has_one_reading_and_merges_when_absent() {
    let doc = |attr: &str| {
        format!(
            r#"<Scheme>
<TestAction{attr}><EnvironmentVariables><EnvironmentVariable key = "TEST_ONLY" value = "1" isEnabled = "YES"></EnvironmentVariable></EnvironmentVariables></TestAction>
<LaunchAction><CommandLineArguments><CommandLineArgument argument = "-Launch" isEnabled = "YES"></CommandLineArgument></CommandLineArguments></LaunchAction>
</Scheme>"#
        )
    };
    let omitted_env = "[test-environment] scheme 'App' omits shouldUseLaunchSchemeArgsEnv while LaunchAction/TestAction defines environment variables or launch arguments";
    let bad_args_env = r#"[test-option] scheme 'App' sets unsupported TestAction attribute shouldUseLaunchSchemeArgsEnv="maybe""#;
    let cases: [(&str, Option<bool>, &[&str]); 5] = [
        (r#" shouldUseLaunchSchemeArgsEnv = "YES""#, Some(true), &[]),
        (r#" shouldUseLaunchSchemeArgsEnv = "yes""#, Some(true), &[]),
        (r#" shouldUseLaunchSchemeArgsEnv = "NO""#, Some(false), &[]),
        ("", None, &[omitted_env]),
        (
            r#" shouldUseLaunchSchemeArgsEnv = "maybe""#,
            None,
            &[omitted_env, bad_args_env],
        ),
    ];
    for (attr, field, want) in cases {
        let p = parse_xcscheme_xml(&doc(attr));
        assert_eq!(p.parse_error, None, "{attr}");
        assert_eq!(p.test_uses_launch_args_env, field, "{attr}");
        assert_eq!(guard_items(&p, SchemeUse::Test), want, "{attr}");
        assert!(guard_items(&p, SchemeUse::Build).is_empty(), "{attr}");
    }
    // Verify resolved config selects LaunchAction args under YES and TestAction env under NO.
    let cfg_yes = crate::xctestplan::resolve_scheme_test_config_for_file(
        Path::new("App.xcscheme"),
        &parse_xcscheme_xml(&doc(r#" shouldUseLaunchSchemeArgsEnv = "YES""#)),
        None,
        None,
    );
    assert_eq!(cfg_yes.raw_arguments, ["-Launch"]);
    assert!(cfg_yes.raw_environment.is_empty());
    let cfg_no = crate::xctestplan::resolve_scheme_test_config_for_file(
        Path::new("App.xcscheme"),
        &parse_xcscheme_xml(&doc(r#" shouldUseLaunchSchemeArgsEnv = "NO""#)),
        None,
        None,
    );
    assert_eq!(
        cfg_no.raw_environment,
        [("TEST_ONLY".to_string(), "1".to_string())]
    );
    assert!(cfg_no.raw_arguments.is_empty());

    let td = tempfile::tempdir().unwrap();
    let proj = td.path().join("Demo.xcodeproj");
    let sdir = proj.join("xcshareddata/xcschemes");
    fs::create_dir_all(&sdir).unwrap();
    fs::write(td.path().join("Store.storekit"), "{}").unwrap();
    for (attr, resolves) in [
        (r#" shouldUseLaunchSchemeArgsEnv = "YES""#, true),
        ("", false),
    ] {
        fs::write(
            sdir.join("App.xcscheme"),
            format!(
                r#"<Scheme><TestAction{attr}></TestAction><LaunchAction><StoreKitConfigurationFileReference identifier = "../../Store.storekit"></StoreKitConfigurationFileReference></LaunchAction></Scheme>"#
            ),
        )
        .unwrap();
        assert_eq!(
            resolve_scheme_storekit_configuration(&proj, "App", Some(td.path())).is_some(),
            resolves,
            "{attr}"
        );
    }
}

/// A-2 round 2: a scheme name is one plain file-name component. A separator, a NUL, or a name
/// that is `.` or `..` names no shared scheme file, so `--scheme ../x` cannot make the guard
/// read a file outside `xcshareddata/xcschemes/`. Other names, `A..B` among them, are file names.
#[test]
fn scheme_names_with_path_syntax_name_no_scheme_file() {
    let td = tempfile::tempdir().unwrap();
    let proj = td.path().join("Demo.xcodeproj");
    let sdir = proj.join("xcshareddata/xcschemes");
    fs::create_dir_all(sdir.join("sub")).unwrap();
    let scheme = r#"<Scheme><BuildAction></BuildAction></Scheme>"#;
    fs::write(sdir.join("App.xcscheme"), scheme).unwrap();
    fs::write(sdir.join("sub/Nested.xcscheme"), scheme).unwrap();
    fs::write(proj.join("xcshareddata/Escape.xcscheme"), scheme).unwrap();
    fs::write(td.path().join("Outside.xcscheme"), scheme).unwrap();
    fs::write(sdir.join("A..B.xcscheme"), scheme).unwrap();

    assert_eq!(
        xcodeproj_scheme_file(&proj, " App "),
        Some(sdir.join("App.xcscheme"))
    );
    assert_eq!(
        xcodeproj_scheme_file(&proj, "A..B"),
        Some(sdir.join("A..B.xcscheme"))
    );
    assert_eq!(
        shared_scheme_path(&proj, "Ap\np"),
        Some(sdir.join("Ap\np.xcscheme"))
    );
    for bad in [
        "../Escape",
        "../../../Outside",
        "sub/Nested",
        "sub\\Nested",
        "..",
        ".",
        " .. ",
        "App\0",
        "",
        "   ",
    ] {
        assert_eq!(xcodeproj_scheme_file(&proj, bad), None, "{bad:?}");
        assert_eq!(shared_scheme_path(&proj, bad), None, "{bad:?}");
        assert_eq!(
            resolve_scheme_blueprint_name(&proj, bad, None),
            None,
            "{bad:?}"
        );
        assert!(
            resolve_scheme_testable_names(&proj, bad, None).is_empty(),
            "{bad:?}"
        );
    }
    // The path of a scheme that does not exist yet (what a build receipt watches for).
    assert_eq!(
        shared_scheme_path(&proj, "Later"),
        Some(sdir.join("Later.xcscheme"))
    );
    assert_eq!(xcodeproj_scheme_file(&proj, "Later"), None);
}

/// A-2 round 2: the guard reads a scheme file only when it is a regular file of at most
/// `MAX_SCHEME_FILE_BYTES` that resolves inside the confinement root; anything else is one
/// `scheme-action` input naming why, never an empty (passing) result.
#[test]
fn scheme_file_guard_refuses_links_large_files_and_paths_outside_root() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("repo");
    let proj = root.join("Demo.xcodeproj");
    let sdir = proj.join("xcshareddata/xcschemes");
    fs::create_dir_all(&sdir).unwrap();
    let outside = td.path().join("outside");
    fs::create_dir_all(outside.join("xcshareddata/xcschemes")).unwrap();
    let with_action = format!(
        "<Scheme><BuildAction>{}</BuildAction></Scheme>",
        shell_action("PreActions", "Gen")
    );
    let plain = "<Scheme><BuildAction></BuildAction></Scheme>";

    let check = |file: &Path, root: Option<&Path>| -> Vec<String> {
        scheme_file_unsupported_inputs(Some(file), root, SchemeUse::Build)
            .into_iter()
            .map(|u| format!("[{}] {}", u.category, u.item))
            .collect()
    };

    // A regular file inside the root is read and checked.
    fs::write(sdir.join("App.xcscheme"), &with_action).unwrap();
    assert_eq!(
        check(&sdir.join("App.xcscheme"), Some(&root)),
        ["[scheme-action] scheme 'App' BuildAction pre-action 'Gen'"]
    );
    fs::write(sdir.join("Plain.xcscheme"), plain).unwrap();
    assert!(check(&sdir.join("Plain.xcscheme"), Some(&root)).is_empty());
    assert!(check(&sdir.join("Plain.xcscheme"), None).is_empty());
    assert!(scheme_file_unsupported_inputs(None, Some(&root), SchemeUse::Build).is_empty());

    // A symbolic link is refused even when its target is a plain scheme inside the root.
    std::os::unix::fs::symlink("Plain.xcscheme", sdir.join("Link.xcscheme")).unwrap();
    assert_eq!(
        check(&sdir.join("Link.xcscheme"), Some(&root)),
        ["[scheme-action] scheme 'Link' file is a symbolic link"]
    );

    // A directory where the file should be.
    fs::create_dir_all(sdir.join("Dir.xcscheme")).unwrap();
    assert_eq!(
        check(&sdir.join("Dir.xcscheme"), Some(&root)),
        ["[scheme-action] scheme 'Dir' file is not a regular file"]
    );

    // One byte over the limit.
    let mut big = plain.as_bytes().to_vec();
    big.resize(super::guard::MAX_SCHEME_FILE_BYTES as usize + 1, b' ');
    fs::write(sdir.join("Big.xcscheme"), &big).unwrap();
    let got = check(&sdir.join("Big.xcscheme"), Some(&root));
    assert_eq!(got.len(), 1);
    assert!(
        got[0].starts_with(
            "[scheme-action] scheme 'Big' file is 2097153 bytes, over the 2097152-byte limit"
        ),
        "{got:?}"
    );
    // Exactly at the limit is read.
    big.truncate(super::guard::MAX_SCHEME_FILE_BYTES as usize);
    fs::write(sdir.join("Edge.xcscheme"), &big).unwrap();
    assert!(check(&sdir.join("Edge.xcscheme"), Some(&root)).is_empty());

    // A file outside the root, named directly or reached through a symlinked directory.
    fs::write(outside.join("xcshareddata/xcschemes/Out.xcscheme"), plain).unwrap();
    assert_eq!(
        check(
            &outside.join("xcshareddata/xcschemes/Out.xcscheme"),
            Some(&root)
        ),
        ["[scheme-action] scheme 'Out' file lies outside the project root"]
    );
    let linked = root.join("Linked.xcodeproj");
    fs::create_dir_all(&linked).unwrap();
    std::os::unix::fs::symlink(outside.join("xcshareddata"), linked.join("xcshareddata")).unwrap();
    assert_eq!(
        check(
            &linked.join("xcshareddata/xcschemes/Out.xcscheme"),
            Some(&root)
        ),
        ["[scheme-action] scheme 'Out' file lies outside the project root"]
    );

    // Missing, not UTF-8, or malformed.
    let missing = check(&sdir.join("Gone.xcscheme"), Some(&root));
    assert_eq!(missing.len(), 1);
    assert!(
        missing[0].starts_with("[scheme-action] scheme 'Gone' could not be read ("),
        "{missing:?}"
    );
    fs::write(sdir.join("Bytes.xcscheme"), b"<Scheme>\xff\xfe</Scheme>").unwrap();
    assert_eq!(
        check(&sdir.join("Bytes.xcscheme"), Some(&root)),
        ["[scheme-action] scheme 'Bytes' file is not UTF-8"]
    );
    fs::write(
        sdir.join("Torn.xcscheme"),
        "<Scheme><BuildAction><PreActions>",
    )
    .unwrap();
    let torn = check(&sdir.join("Torn.xcscheme"), Some(&root));
    assert_eq!(torn.len(), 1);
    assert!(
        torn[0].starts_with("[scheme-action] scheme 'Torn' could not be parsed: "),
        "{torn:?}"
    );
}

/// A-2 round 3: every reader of a scheme file before the guard uses the guard's bounded reader,
/// and a workspace scheme entry that reader refuses (a symbolic link, a directory, which is the
/// branch a FIFO takes too, a file over the size limit, one that is not UTF-8) still resolves,
/// with nothing read from it, so the guard reports it. Before, the lookup went on to a member
/// project's scheme of the same name and the run passed.
#[test]
fn workspace_scheme_entries_the_reader_refuses_resolve_and_fail_closed() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("repo");
    let ws_dir = root.join("App.xcworkspace");
    let first = root.join("First.xcodeproj");
    let second = root.join("Second.xcodeproj");
    for c in [&ws_dir, &first, &second] {
        fs::create_dir_all(c.join("xcshareddata/xcschemes")).unwrap();
    }
    fs::write(
        ws_dir.join("contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version = "1.0">
   <FileRef location = "group:First.xcodeproj"></FileRef>
   <FileRef location = "group:Second.xcodeproj"></FileRef>
</Workspace>
"#,
    )
    .unwrap();
    let ws = parse_xcworkspace(&ws_dir).unwrap();
    let scheme = r#"<Scheme>
   <BuildAction><BuildActionEntries><BuildActionEntry buildForRunning = "YES">
      <BuildableReference BuildableName = "App.app" BlueprintName = "App"
         ReferencedContainer = "container:Second.xcodeproj"></BuildableReference>
   </BuildActionEntry></BuildActionEntries></BuildAction>
   <TestAction buildConfiguration = "Debug"><Testables><TestableReference skipped = "NO">
      <BuildableReference BuildableName = "AppTests.xctest" BlueprintName = "AppTests"
         ReferencedContainer = "container:Second.xcodeproj"></BuildableReference>
   </TestableReference></Testables></TestAction>
   <LaunchAction buildConfiguration = "Beta"></LaunchAction>
</Scheme>"#;
    // The member scheme a refused entry used to fall through to.
    let member = second.join("xcshareddata/xcschemes/App.xcscheme");
    fs::write(&member, scheme).unwrap();
    let resolved = resolve_workspace_scheme(&ws, "App").unwrap();
    assert_eq!(resolved.scheme_file, member);
    assert_eq!(resolved.primary_blueprint_name.as_deref(), Some("App"));
    assert_eq!(resolved.testable_names, ["AppTests"]);
    assert_eq!(
        resolve_scheme_build_configurations(&ws_dir, "App", None)
            .launch
            .as_deref(),
        Some("Beta")
    );

    let mut big = scheme.as_bytes().to_vec();
    big.resize(super::guard::MAX_SCHEME_FILE_BYTES as usize + 1, b' ');
    type Make<'a> = &'a dyn Fn(&Path);
    let cases: [(&str, Make<'_>, &str); 4] = [
        (
            "symlink",
            &|p| std::os::unix::fs::symlink(&member, p).unwrap(),
            "file is a symbolic link",
        ),
        (
            "directory",
            &|p| fs::create_dir_all(p).unwrap(),
            "file is not a regular file",
        ),
        ("oversized", &|p| fs::write(p, &big).unwrap(), "over the"),
        (
            "not UTF-8",
            &|p| fs::write(p, b"<Scheme>\xff\xfe</Scheme>").unwrap(),
            "file is not UTF-8",
        ),
    ];
    // In the workspace's own schemes, and in a member looked up before `Second.xcodeproj`.
    for container in [&ws_dir, &first] {
        let entry = container.join("xcshareddata/xcschemes/App.xcscheme");
        for (name, make, why) in &cases {
            make(&entry);
            let got = resolve_workspace_scheme(&ws, " App ").unwrap();
            assert_eq!(
                got,
                ResolvedWorkspaceScheme {
                    scheme_name: "App".into(),
                    scheme_file: entry.clone(),
                    ..Default::default()
                },
                "{name} in {}",
                container.display()
            );
            let issues: Vec<String> = scheme_file_unsupported_inputs(
                Some(&got.scheme_file),
                Some(&root),
                SchemeUse::Test,
            )
            .into_iter()
            .map(|u| format!("[{}] {}", u.category, u.item))
            .collect();
            assert!(
                issues.len() == 1
                    && issues[0].starts_with("[scheme-action] scheme 'App' ")
                    && issues[0].contains(why),
                "{name}: {issues:?}"
            );
            // Nothing from the refused entry or the member behind it.
            assert_eq!(
                resolve_scheme_build_configurations(&ws_dir, "App", None),
                SchemeBuildConfigurations::default(),
                "{name}"
            );
            assert_eq!(
                resolve_scheme_storekit_configuration(&ws_dir, "App", None),
                None,
                "{name}"
            );
            if fs::symlink_metadata(&entry).unwrap().is_dir() {
                fs::remove_dir(&entry).unwrap();
            } else {
                fs::remove_file(&entry).unwrap();
            }
        }
    }

    // The same entries in a lone project: the entry is the scheme file the guard reports, and
    // the readers before it read nothing.
    let sdir = second.join("xcshareddata/xcschemes");
    for (name, make, _) in &cases {
        let entry = sdir.join("Odd.xcscheme");
        make(&entry);
        assert_eq!(
            xcodeproj_scheme_file(&second, "Odd"),
            Some(entry.clone()),
            "{name}"
        );
        assert_eq!(
            resolve_scheme_blueprint_name(&second, "Odd", Some(&root)),
            None,
            "{name}"
        );
        assert!(
            resolve_scheme_testable_names(&second, "Odd", Some(&root)).is_empty(),
            "{name}"
        );
        assert_eq!(
            resolve_scheme_build_configurations(&second, "Odd", None),
            SchemeBuildConfigurations::default(),
            "{name}"
        );
        assert!(
            !scheme_file_unsupported_inputs(Some(&entry), Some(&root), SchemeUse::Build).is_empty(),
            "{name}"
        );
        if fs::symlink_metadata(&entry).unwrap().is_dir() {
            fs::remove_dir(&entry).unwrap();
        } else {
            fs::remove_file(&entry).unwrap();
        }
    }

    // A name with path syntax has no candidate anywhere, so it resolves to nothing rather than
    // to a file outside `xcschemes/`.
    fs::write(root.join("Escape.xcscheme"), scheme).unwrap();
    for bad in ["../../../Escape", "..", ".", "a/b", "a\\b", "a\0b", ""] {
        assert!(workspace_scheme_candidates(&ws, bad).is_empty(), "{bad:?}");
        assert_eq!(resolve_workspace_scheme(&ws, bad), None, "{bad:?}");
    }
    // The candidates, in lookup order.
    assert_eq!(
        workspace_scheme_candidates(&ws, "New")
            .into_iter()
            .map(|(owner, file)| (owner, file.strip_prefix(&root).unwrap().to_path_buf()))
            .collect::<Vec<_>>(),
        [
            (
                ws_dir.clone(),
                PathBuf::from("App.xcworkspace/xcshareddata/xcschemes/New.xcscheme")
            ),
            (
                first.clone(),
                PathBuf::from("First.xcodeproj/xcshareddata/xcschemes/New.xcscheme")
            ),
            (
                second.clone(),
                PathBuf::from("Second.xcodeproj/xcshareddata/xcschemes/New.xcscheme")
            ),
        ]
    );
}

#[cfg(unix)]
#[test]
fn direct_scheme_readers_refuse_symlinked_xcshareddata_escaping_confinement_root() {
    use std::os::unix::fs::symlink;

    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("repo");
    let standalone_root = td.path().join("standalone");
    let outside = td.path().join("outside");
    let standalone_outside = td.path().join("standalone_outside");
    let ws_dir = root.join("App.xcworkspace");
    let valid_proj = root.join("Valid.xcodeproj");
    let member_proj = root.join("Member.xcodeproj");
    let standalone_escaped = standalone_root.join("StandaloneEscaped.xcodeproj");

    fs::create_dir_all(ws_dir.join("xcshareddata/xcschemes")).unwrap();
    fs::create_dir_all(valid_proj.join("xcshareddata/xcschemes")).unwrap();
    fs::create_dir_all(&member_proj).unwrap();
    fs::create_dir_all(&standalone_escaped).unwrap();
    fs::create_dir_all(outside.join("xcshareddata/xcschemes")).unwrap();
    fs::create_dir_all(standalone_outside.join("xcshareddata/xcschemes")).unwrap();

    // Place valid `.storekit` files inside `root` and `standalone_root`, plus an outside
    // `.storekit` file to verify workspace StoreKit confinement when `confine_root = None`.
    let sk_file = root.join("App.storekit");
    fs::write(&sk_file, r#"{"identifier":"APP"}"#).unwrap();
    let outside_sk_file = td.path().join("outside.storekit");
    fs::write(&outside_sk_file, r#"{"identifier":"OUTSIDE"}"#).unwrap();
    let standalone_sk_file = standalone_root.join("App.storekit");
    fs::write(&standalone_sk_file, r#"{"identifier":"APP"}"#).unwrap();

    let scheme_xml = |bp: &str, cfg: &str, sk: &Path| {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version = "1.7">
   <BuildAction><BuildActionEntries><BuildActionEntry buildForRunning = "YES" buildForArchiving = "YES">
      <BuildableReference BuildableName = "{bp}.app" BlueprintName = "{bp}"
         ReferencedContainer = "container:{bp}.xcodeproj"></BuildableReference>
   </BuildActionEntry></BuildActionEntries></BuildAction>
   <TestAction buildConfiguration = "{cfg}" shouldUseLaunchSchemeArgsEnv = "YES"><Testables><TestableReference skipped = "NO">
      <BuildableReference BuildableName = "{bp}Tests.xctest" BlueprintName = "{bp}Tests"
         ReferencedContainer = "container:{bp}.xcodeproj"></BuildableReference>
   </TestableReference></Testables></TestAction>
   <LaunchAction buildConfiguration = "{cfg}">
      <BuildableProductRunnable>
         <BuildableReference BuildableName = "{bp}.app" BlueprintName = "{bp}"
            ReferencedContainer = "container:{bp}.xcodeproj"></BuildableReference>
      </BuildableProductRunnable>
      <StoreKitConfigurationFileReference identifier = "{sk}" />
   </LaunchAction>
</Scheme>"#,
            sk = sk.display()
        )
    };

    fs::write(
        ws_dir.join("contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version = "1.0">
   <FileRef location = "group:Member.xcodeproj"></FileRef>
   <FileRef location = "group:Valid.xcodeproj"></FileRef>
</Workspace>
"#,
    )
    .unwrap();
    fs::write(valid_proj.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();
    fs::write(member_proj.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();
    fs::write(
        standalone_escaped.join("project.pbxproj"),
        "// !$*UTF8*$!\n{}\n",
    )
    .unwrap();

    // Valid in-root schemes in `Valid.xcodeproj`: one with in-root StoreKit, one whose StoreKit
    // reference attempts to escape `ws.workspace_root`.
    fs::write(
        valid_proj.join("xcshareddata/xcschemes/ValidApp.xcscheme"),
        scheme_xml("ValidApp", "ValidCfg", &sk_file),
    )
    .unwrap();
    fs::write(
        valid_proj.join("xcshareddata/xcschemes/EscapeStorekit.xcscheme"),
        scheme_xml("ValidApp", "ValidCfg", &outside_sk_file),
    )
    .unwrap();

    // Parse workspace cleanly before planting the escaped `xcshareddata` symlink so
    // `resolve_workspace_scheme` is exercised directly against an already-parsed workspace.
    let ws = parse_xcworkspace(&ws_dir).unwrap();

    // Valid workspace lookups pass with `confine_root = None`, while an escaping `.storekit` ref
    // is refused via `ws.workspace_root`.
    let valid_res = resolve_workspace_scheme(&ws, "ValidApp").unwrap();
    assert_eq!(
        valid_res.primary_blueprint_name.as_deref(),
        Some("ValidApp")
    );
    assert_eq!(valid_res.testable_names, ["ValidAppTests"]);
    assert_eq!(
        resolve_scheme_build_configurations(&ws_dir, "ValidApp", None)
            .launch
            .as_deref(),
        Some("ValidCfg")
    );
    assert_eq!(
        resolve_scheme_storekit_configuration(&ws_dir, "ValidApp", None),
        Some(fs::canonicalize(&sk_file).unwrap())
    );
    assert_eq!(
        resolve_scheme_storekit_configuration(&ws_dir, "EscapeStorekit", None),
        None,
        "workspace StoreKit lookup must enforce ws.workspace_root even when confine_root is None"
    );

    // Plant outside schemes reached via symlinked `xcshareddata/` directories.
    fs::write(
        outside.join("xcshareddata/xcschemes/EscapedApp.xcscheme"),
        scheme_xml("EscapedApp", "EscapedCfg", &sk_file),
    )
    .unwrap();
    fs::write(
        standalone_outside.join("xcshareddata/xcschemes/EscapedApp.xcscheme"),
        scheme_xml("EscapedApp", "EscapedCfg", &standalone_sk_file),
    )
    .unwrap();
    symlink(
        outside.join("xcshareddata"),
        member_proj.join("xcshareddata"),
    )
    .unwrap();
    symlink(
        standalone_outside.join("xcshareddata"),
        standalone_escaped.join("xcshareddata"),
    )
    .unwrap();

    // 1. `discover_shared_app_schemes_in_container` lists ValidApp but NOT EscapedApp.
    let ws_args = vec!["-workspace".to_string(), "App.xcworkspace".to_string()];
    let discovered_apps = discover_shared_app_schemes_in_container(&root, &ws_args);
    assert!(
        discovered_apps.contains(&"ValidApp".to_string()),
        "valid in-root scheme must still be discovered: {discovered_apps:?}"
    );
    assert!(
        !discovered_apps.contains(&"EscapedApp".to_string()),
        "escaped xcshareddata scheme must NOT be classified as a primary app: {discovered_apps:?}"
    );

    // 2 & 3. Exercise both member-owned (`Member.xcodeproj/xcshareddata -> outside`) and
    //    workspace-owned (`App.xcworkspace/xcshareddata -> outside`) escapes directly against the
    //    parsed workspace (`resolve_workspace_scheme`, `resolve_workspace_scheme_build_configurations`,
    //    `resolve_workspace_scheme_storekit_configuration`) so `read_parsed_scheme(..., Some(&ws.workspace_root))`
    //    is verified non-vacuously without `parse_xcworkspace` short-circuiting first.
    let escaped_res = resolve_workspace_scheme(&ws, "EscapedApp").unwrap();
    assert_eq!(
        escaped_res.scheme_file,
        member_proj.join("xcshareddata/xcschemes/EscapedApp.xcscheme")
    );
    assert_eq!(escaped_res.primary_blueprint_name, None);
    assert!(escaped_res.testable_names.is_empty());
    assert_eq!(
        resolve_workspace_scheme_build_configurations(&ws, "EscapedApp"),
        SchemeBuildConfigurations::default(),
        "escaped member scheme must return default configs via ws.workspace_root"
    );
    assert_eq!(
        resolve_workspace_scheme_storekit_configuration(&ws, &ws_dir, "EscapedApp"),
        None,
        "escaped member scheme must return None storekit via ws.workspace_root"
    );

    // Workspace's own `App.xcworkspace/xcshareddata -> outside/xcshareddata`:
    fs::remove_dir_all(ws_dir.join("xcshareddata")).unwrap();
    symlink(outside.join("xcshareddata"), ws_dir.join("xcshareddata")).unwrap();
    let ws_own_escaped = resolve_workspace_scheme(&ws, "EscapedApp").unwrap();
    assert_eq!(
        ws_own_escaped.scheme_file,
        ws_dir.join("xcshareddata/xcschemes/EscapedApp.xcscheme")
    );
    assert_eq!(ws_own_escaped.primary_blueprint_name, None);
    assert!(ws_own_escaped.testable_names.is_empty());
    assert_eq!(
        resolve_workspace_scheme_build_configurations(&ws, "EscapedApp"),
        SchemeBuildConfigurations::default(),
        "escaped workspace-owned scheme must return default configs via ws.workspace_root"
    );
    assert_eq!(
        resolve_workspace_scheme_storekit_configuration(&ws, &ws_dir, "EscapedApp"),
        None,
        "escaped workspace-owned scheme must return None storekit via ws.workspace_root"
    );

    // End-to-end public entrypoints also refuse under both `None` and `Some(&root)`.
    for root_opt in [None, Some(root.as_path())] {
        assert_eq!(
            resolve_scheme_build_configurations(&ws_dir, "EscapedApp", root_opt),
            SchemeBuildConfigurations::default(),
            "escaped workspace scheme must return default configs (root={root_opt:?})"
        );
        assert_eq!(
            resolve_scheme_storekit_configuration(&ws_dir, "EscapedApp", root_opt),
            None,
            "escaped workspace scheme must return None storekit (root={root_opt:?})"
        );
    }

    // 4. Standalone `.xcodeproj` with `xcshareddata -> standalone_outside/xcshareddata` is refused
    //    across blueprint, testable, build configuration, and StoreKit readers.
    assert_eq!(
        resolve_scheme_blueprint_name(&valid_proj, "ValidApp", Some(&root)).as_deref(),
        Some("ValidApp")
    );
    for root_opt in [None, Some(standalone_root.as_path())] {
        assert_eq!(
            resolve_scheme_blueprint_name(&standalone_escaped, "EscapedApp", root_opt),
            None,
            "escaped standalone xcodeproj must return None blueprint (root={root_opt:?})"
        );
        assert!(
            resolve_scheme_testable_names(&standalone_escaped, "EscapedApp", root_opt).is_empty(),
            "escaped standalone xcodeproj must return empty testables (root={root_opt:?})"
        );
        assert_eq!(
            resolve_scheme_build_configurations(&standalone_escaped, "EscapedApp", root_opt),
            SchemeBuildConfigurations::default(),
            "escaped standalone xcodeproj must return default configs (root={root_opt:?})"
        );
        assert_eq!(
            resolve_scheme_storekit_configuration(&standalone_escaped, "EscapedApp", root_opt),
            None,
            "escaped standalone xcodeproj must return None storekit (root={root_opt:?})"
        );
    }

    // 5. `validate_confined_storekit_file` normalizes empty root to "." and fails closed on
    //    missing roots and file-as-root instead of matching `starts_with("")`.
    assert_eq!(
        validate_confined_storekit_file(&sk_file, Some(&root)),
        Some(fs::canonicalize(&sk_file).unwrap())
    );
    assert_eq!(
        validate_confined_storekit_file(&sk_file, Some(Path::new(""))),
        None
    );
    assert_eq!(
        validate_confined_storekit_file(&sk_file, Some(&root.join("missing-root"))),
        None
    );
    assert_eq!(
        validate_confined_storekit_file(&sk_file, Some(&sk_file)),
        None
    );
}

#[cfg(unix)]
#[test]
fn standalone_xcodeproj_in_repo_xcshareddata_symlink_matches_guard_confinement() {
    use std::os::unix::fs::symlink;

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let outside = td.path().join("outside");
    let proj = repo.join("App.xcodeproj");
    let in_repo_shared = repo.join("shared_schemes");
    let out_shared = outside.join("shared_schemes");

    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(in_repo_shared.join("xcschemes")).unwrap();
    fs::create_dir_all(out_shared.join("xcschemes")).unwrap();
    fs::write(proj.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();

    let scheme_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version = "1.7">
   <BuildAction><BuildActionEntries><BuildActionEntry buildForRunning = "YES" buildForArchiving = "YES">
      <BuildableReference BuildableName = "App.app" BlueprintName = "AppTarget"
         ReferencedContainer = "container:App.xcodeproj"></BuildableReference>
   </BuildActionEntry></BuildActionEntries></BuildAction>
   <TestAction buildConfiguration = "CustomTest"><Testables><TestableReference skipped = "NO">
      <BuildableReference BuildableName = "AppTests.xctest" BlueprintName = "AppTests"
         ReferencedContainer = "container:App.xcodeproj"></BuildableReference>
   </TestableReference></Testables></TestAction>
   <LaunchAction buildConfiguration = "CustomCfg">
      <BuildableProductRunnable>
         <BuildableReference BuildableName = "App.app" BlueprintName = "AppTarget"
            ReferencedContainer = "container:App.xcodeproj"></BuildableReference>
      </BuildableProductRunnable>
   </LaunchAction>
</Scheme>"#;
    fs::write(in_repo_shared.join("xcschemes/App.xcscheme"), scheme_xml).unwrap();
    fs::write(out_shared.join("xcschemes/App.xcscheme"), scheme_xml).unwrap();

    // In-repo symlinked `xcshareddata` -> `repo/shared_schemes`: accepted by the guard AND by
    // blueprint, testable, and build-configuration readers when passed `Some(&repo)`.
    symlink(&in_repo_shared, proj.join("xcshareddata")).unwrap();
    let scheme_file = xcodeproj_scheme_file(&proj, "App").unwrap();
    assert!(
        scheme_file_unsupported_inputs(Some(&scheme_file), Some(&repo), SchemeUse::Build)
            .is_empty(),
        "guard must accept in-repo symlinked xcshareddata"
    );
    assert_eq!(
        resolve_scheme_blueprint_name(&proj, "App", Some(&repo)).as_deref(),
        Some("AppTarget")
    );
    assert_eq!(
        resolve_scheme_testable_names(&proj, "App", Some(&repo)),
        vec!["AppTests".to_string()]
    );
    assert_eq!(
        resolve_scheme_build_configurations(&proj, "App", Some(&repo))
            .launch
            .as_deref(),
        Some("CustomCfg")
    );

    // Out-of-repo symlinked `xcshareddata` -> `outside/shared_schemes`: refused by all four.
    fs::remove_file(proj.join("xcshareddata")).unwrap();
    symlink(&out_shared, proj.join("xcshareddata")).unwrap();
    let escaped_issues =
        scheme_file_unsupported_inputs(Some(&scheme_file), Some(&repo), SchemeUse::Build);
    assert!(
        escaped_issues.len() == 1 && escaped_issues[0].item.contains("outside the project root"),
        "{escaped_issues:?}"
    );
    assert_eq!(
        resolve_scheme_blueprint_name(&proj, "App", Some(&repo)),
        None
    );
    assert!(resolve_scheme_testable_names(&proj, "App", Some(&repo)).is_empty());
    assert_eq!(
        resolve_scheme_build_configurations(&proj, "App", Some(&repo)),
        SchemeBuildConfigurations::default()
    );

    // Subdirectory project (`repo/ios/App.xcodeproj/xcshareddata -> ../../shared/xcshareddata`
    // + `repo/ios/Products.storekit`): guard, blueprint, testables, build configurations, and
    // StoreKit resolution all accept `Some(&repo)`, all reject narrower `Some(&ios_dir)` (what
    // `proj.source_root` would pass), and all reject an out-of-repo symlink under `Some(&repo)`.
    let ios_dir = repo.join("ios");
    let sub_proj = ios_dir.join("App.xcodeproj");
    let sub_in_repo_shared = repo.join("shared/xcshareddata");
    let sub_out_shared = outside.join("shared/xcshareddata");
    let sub_storekit = ios_dir.join("Products.storekit");

    fs::create_dir_all(&sub_proj).unwrap();
    fs::create_dir_all(sub_in_repo_shared.join("xcschemes")).unwrap();
    fs::create_dir_all(sub_out_shared.join("xcschemes")).unwrap();
    fs::write(sub_proj.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();
    fs::write(&sub_storekit, "{}\n").unwrap();

    let sub_scheme_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version = "1.7">
   <BuildAction><BuildActionEntries><BuildActionEntry buildForRunning = "YES" buildForArchiving = "YES">
      <BuildableReference BuildableName = "App.app" BlueprintName = "AppTarget"
         ReferencedContainer = "container:App.xcodeproj"></BuildableReference>
   </BuildActionEntry></BuildActionEntries></BuildAction>
   <TestAction buildConfiguration = "CustomTest" shouldUseLaunchSchemeArgsEnv = "YES"><Testables><TestableReference skipped = "NO">
      <BuildableReference BuildableName = "AppTests.xctest" BlueprintName = "AppTests"
         ReferencedContainer = "container:App.xcodeproj"></BuildableReference>
   </TestableReference></Testables>
      <StoreKitConfigurationFileReference identifier = "Products.storekit"></StoreKitConfigurationFileReference>
   </TestAction>
   <LaunchAction buildConfiguration = "CustomCfg">
      <BuildableProductRunnable>
         <BuildableReference BuildableName = "App.app" BlueprintName = "AppTarget"
            ReferencedContainer = "container:App.xcodeproj"></BuildableReference>
      </BuildableProductRunnable>
   </LaunchAction>
</Scheme>"#;
    fs::write(
        sub_in_repo_shared.join("xcschemes/App.xcscheme"),
        sub_scheme_xml,
    )
    .unwrap();
    fs::write(
        sub_out_shared.join("xcschemes/App.xcscheme"),
        sub_scheme_xml,
    )
    .unwrap();

    symlink("../../shared/xcshareddata", sub_proj.join("xcshareddata")).unwrap();
    let sub_scheme_file = xcodeproj_scheme_file(&sub_proj, "App").unwrap();
    let expected_storekit = fs::canonicalize(&sub_storekit).unwrap();

    // Accepted with repo confinement root (`Some(&repo)`).
    assert!(
        scheme_file_unsupported_inputs(Some(&sub_scheme_file), Some(&repo), SchemeUse::Test)
            .is_empty(),
        "guard must accept subdirectory project symlinked into repo/shared/xcshareddata"
    );
    assert_eq!(
        resolve_scheme_blueprint_name(&sub_proj, "App", Some(&repo)).as_deref(),
        Some("AppTarget")
    );
    assert_eq!(
        resolve_scheme_testable_names(&sub_proj, "App", Some(&repo)),
        vec!["AppTests".to_string()]
    );
    let sub_cfgs = resolve_scheme_build_configurations(&sub_proj, "App", Some(&repo));
    assert_eq!(sub_cfgs.test.as_deref(), Some("CustomTest"));
    assert_eq!(sub_cfgs.launch.as_deref(), Some("CustomCfg"));
    assert_eq!(
        resolve_scheme_storekit_configuration(&sub_proj, "App", Some(&repo)),
        Some(expected_storekit)
    );

    // Contrasting narrower `Some(&ios_dir)` rejects the sibling-dir symlink across all five.
    let narrow_issues =
        scheme_file_unsupported_inputs(Some(&sub_scheme_file), Some(&ios_dir), SchemeUse::Test);
    assert!(
        narrow_issues.len() == 1 && narrow_issues[0].item.contains("outside the project root"),
        "{narrow_issues:?}"
    );
    assert_eq!(
        resolve_scheme_blueprint_name(&sub_proj, "App", Some(&ios_dir)),
        None
    );
    assert!(resolve_scheme_testable_names(&sub_proj, "App", Some(&ios_dir)).is_empty());
    assert_eq!(
        resolve_scheme_build_configurations(&sub_proj, "App", Some(&ios_dir)),
        SchemeBuildConfigurations::default()
    );
    assert_eq!(
        resolve_scheme_storekit_configuration(&sub_proj, "App", Some(&ios_dir)),
        None
    );

    // Out-of-repo symlink is refused by all five even under `Some(&repo)`.
    fs::remove_file(sub_proj.join("xcshareddata")).unwrap();
    symlink(&sub_out_shared, sub_proj.join("xcshareddata")).unwrap();
    let sub_escaped_issues =
        scheme_file_unsupported_inputs(Some(&sub_scheme_file), Some(&repo), SchemeUse::Test);
    assert!(
        sub_escaped_issues.len() == 1
            && sub_escaped_issues[0]
                .item
                .contains("outside the project root"),
        "{sub_escaped_issues:?}"
    );
    assert_eq!(
        resolve_scheme_blueprint_name(&sub_proj, "App", Some(&repo)),
        None
    );
    assert!(resolve_scheme_testable_names(&sub_proj, "App", Some(&repo)).is_empty());
    assert_eq!(
        resolve_scheme_build_configurations(&sub_proj, "App", Some(&repo)),
        SchemeBuildConfigurations::default()
    );
    assert_eq!(
        resolve_scheme_storekit_configuration(&sub_proj, "App", Some(&repo)),
        None
    );
}

#[test]
fn test_action_allowlist_permits_boilerplate_and_fails_closed_on_options_and_unknowns() {
    // Harmless IDE metadata, modeled elements (MacroExpansion, Testables, StoreKit), empty
    // containers, disabled AdditionalOption, and explicit default/off flags must all pass.
    let clean = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "1600" version = "1.7">
   <BuildAction parallelizeBuildables = "YES" buildImplicitDependencies = "YES">
      <BuildActionEntries>
         <BuildActionEntry buildForTesting = "YES" buildForRunning = "YES">
            <BuildableReference BlueprintName = "App" BuildableName = "App.app" ReferencedContainer = "container:App.xcodeproj" />
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
   <TestAction
      buildConfiguration = "Debug"
      selectedDebuggerIdentifier = ""
      selectedLauncherIdentifier = "Xcode.IDEFoundation.Launcher.PosixSpawn"
      shouldUseLaunchSchemeArgsEnv = "YES"
      shouldAutocreateTestPlan = "YES"
      codeCoverageEnabled = "NO"
      onlyGenerateCoverageForSpecifiedTargets = "NO"
      enableAddressSanitizer = "NO"
      enableMemoryTaggingAddressSanitizer = "NO"
      enableThreadSanitizer = "NO"
      enableUBSanitizer = "NO"
      disableMainThreadChecker = "YES"
      disablePerformanceAntipatternChecker = "YES"
      enableThreadPerformanceChecker = "YES"
      useCustomWorkingDirectory = "NO"
      language = ""
      region = "">
      <MacroExpansion>
         <BuildableReference BlueprintName = "App" BuildableName = "App.app" ReferencedContainer = "container:App.xcodeproj" />
      </MacroExpansion>
      <StoreKitConfigurationFileReference identifier = "App.storekit" />
      <AdditionalOptions>
         <AdditionalOption key = "MallocScribble" value = "" isEnabled = "NO" />
      </AdditionalOptions>
      <CommandLineArguments></CommandLineArguments>
      <EnvironmentVariables></EnvironmentVariables>
      <Testables>
         <TestableReference skipped = "NO" parallelizable = "YES">
            <BuildableReference BlueprintName = "AppTests" BuildableName = "AppTests.xctest" ReferencedContainer = "container:App.xcodeproj" />
         </TestableReference>
      </Testables>
   </TestAction>
</Scheme>"#;
    let parsed_clean = parse_xcscheme_xml(clean);
    assert_eq!(parsed_clean.parse_error, None);
    for use_ in [SchemeUse::Build, SchemeUse::Archive, SchemeUse::Test] {
        assert!(
            guard_items(&parsed_clean, use_).is_empty(),
            "clean boilerplate scheme must pass {use_:?}: {:?}",
            guard_items(&parsed_clean, use_)
        );
    }

    // Empty `<AdditionalOptions></AdditionalOptions>` (observed in corpus schemes) must pass.
    let empty_opts = parse_xcscheme_xml(
        r#"<Scheme><BuildAction/><TestAction shouldUseLaunchSchemeArgsEnv="YES"><AdditionalOptions></AdditionalOptions></TestAction></Scheme>"#,
    );
    assert!(guard_items(&empty_opts, SchemeUse::Test).is_empty());

    // Every non-allowlisted `<TestAction>` attribute or non-default value must fail closed on
    // `SchemeUse::Test` (while leaving `SchemeUse::Build` and `SchemeUse::Archive` unaffected).
    let attr_cases = [
        r#"enableAddressSanitizer="YES""#,
        r#"enableMemoryTaggingAddressSanitizer="YES""#,
        r#"enableThreadSanitizer="YES""#,
        r#"enableUBSanitizer="YES""#,
        r#"enableASanStackUseAfterReturn="YES""#,
        r#"enableMainThreadChecker="YES""#,
        r#"disableMainThreadChecker="maybe""#,
        r#"disablePerformanceAntipatternChecker="maybe""#,
        r#"enableThreadPerformanceChecker="maybe""#,
        r#"codeCoverageEnabled="YES""#,
        r#"onlyGenerateCoverageForSpecifiedTargets="YES""#,
        r#"language="fr""#,
        r#"region="US""#,
        r#"enableGPUValidationMode="1""#,
        r#"systemAttachmentLifetime="keepAlways""#,
        r#"userAttachmentLifetime="keepNever""#,
        r#"testExecutionOrdering="random""#,
        r#"shouldAutocreateTestPlan="maybe""#,
        r#"futureUnknownXcodeOption="YES""#,
    ];
    for attr in attr_cases {
        let raw = format!(
            r#"<Scheme><BuildAction/><TestAction buildConfiguration="Debug" shouldUseLaunchSchemeArgsEnv="YES" {attr}></TestAction></Scheme>"#
        );
        let p = parse_xcscheme_xml(&raw);
        assert_eq!(p.parse_error, None, "{attr}");
        assert!(
            guard_items(&p, SchemeUse::Build).is_empty(),
            "Build must ignore TestAction attr {attr}"
        );
        assert!(
            guard_items(&p, SchemeUse::Archive).is_empty(),
            "Archive must ignore TestAction attr {attr}"
        );
        let test_items = guard_items(&p, SchemeUse::Test);
        assert_eq!(test_items.len(), 1, "{attr}: {test_items:?}");
        assert!(
            test_items[0]
                .starts_with("[test-option] scheme 'App' sets unsupported TestAction attribute "),
            "{attr}: {test_items:?}"
        );
    }

    // `shouldUseLaunchSchemeArgsEnv` must be strictly "YES" or "NO" (case-insensitive);
    // numeric/ambiguous values like "1" or "maybe" fail closed as [test-option].
    for bad_val in ["1", "true", "maybe"] {
        let raw = format!(
            r#"<Scheme><BuildAction/><TestAction buildConfiguration="Debug" shouldUseLaunchSchemeArgsEnv="{bad_val}"></TestAction></Scheme>"#
        );
        let p = parse_xcscheme_xml(&raw);
        assert_eq!(p.parse_error, None, "{bad_val}");
        assert!(guard_items(&p, SchemeUse::Build).is_empty());
        assert!(guard_items(&p, SchemeUse::Archive).is_empty());
        assert_eq!(
            guard_items(&p, SchemeUse::Test),
            [format!(
                r#"[test-option] scheme 'App' sets unsupported TestAction attribute shouldUseLaunchSchemeArgsEnv="{bad_val}""#
            )]
        );
    }

    // Duplicate XML attributes (forbidden by XML 1.0) fail closed via `parse_error`.
    let dup_attr = parse_xcscheme_xml(
        r#"<Scheme><BuildAction/><TestAction codeCoverageEnabled="NO" codeCoverageEnabled="YES"/></Scheme>"#,
    );
    assert!(
        dup_attr.parse_error.as_deref().is_some_and(
            |e| e.contains("duplicate attribute 'codeCoverageEnabled' on <TestAction>")
        ),
        "{:?}",
        dup_attr.parse_error
    );
    for use_ in [SchemeUse::Build, SchemeUse::Archive, SchemeUse::Test] {
        assert_eq!(
            guard_items(&dup_attr, use_),
            [
                "[scheme-action] scheme 'App' could not be parsed: duplicate attribute 'codeCoverageEnabled' on <TestAction>"
            ],
            "{use_:?}"
        );
    }

    // Non-allowlisted `<TestAction>` direct children, enabled `<AdditionalOption>`, and
    // non-allowlisted `<TestableReference>` attributes/children must fail closed.
    let elem_cases: [(&str, &str); 6] = [
        (
            r#"<CodeCoverageTargets><BuildableReference BlueprintName="App" BuildableName="App.app"/></CodeCoverageTargets>"#,
            "[test-option] scheme 'App' uses unsupported TestAction element <CodeCoverageTargets>",
        ),
        (
            r#"<LocationScenarioReference identifier="San Francisco, CA, USA" referenceType="1"/>"#,
            "[test-option] scheme 'App' uses unsupported TestAction element <LocationScenarioReference>",
        ),
        (
            r#"<FutureXcodeTestElement foo="bar"/>"#,
            "[test-option] scheme 'App' uses unsupported TestAction element <FutureXcodeTestElement>",
        ),
        (
            r#"<AdditionalOptions><AdditionalOption key="MallocStackLogging" value="" isEnabled="YES"/></AdditionalOptions>"#,
            "[test-option] scheme 'App' enables 1 TestAction additional option(s): MallocStackLogging",
        ),
        (
            r#"<Testables><TestableReference skipped="NO" testExecutionOrdering="random"><BuildableReference BlueprintName="AppTests" BuildableName="AppTests.xctest"/></TestableReference></Testables>"#,
            r#"[test-option] scheme 'App' sets unsupported TestableReference attribute testExecutionOrdering="random""#,
        ),
        (
            r#"<Testables><TestableReference skipped="NO"><BuildableReference BlueprintName="AppTests" BuildableName="AppTests.xctest"/><LocationScenarioReference identifier="London" referenceType="1"/></TestableReference></Testables>"#,
            "[test-option] scheme 'App' uses unsupported TestableReference element <LocationScenarioReference>",
        ),
    ];
    for (inner, want) in elem_cases {
        let raw = format!(
            r#"<Scheme><BuildAction/><TestAction buildConfiguration="Debug" shouldUseLaunchSchemeArgsEnv="YES">{inner}</TestAction></Scheme>"#
        );
        let p = parse_xcscheme_xml(&raw);
        assert_eq!(p.parse_error, None, "{inner}");
        assert_eq!(guard_items(&p, SchemeUse::Test), [want], "{inner}");
        assert!(guard_items(&p, SchemeUse::Build).is_empty(), "{inner}");
    }
}

#[test]
fn build_action_implicit_dependencies_no_fails_closed_for_build_archive_and_test() {
    for attr in [
        "",
        r#" buildImplicitDependencies="YES""#,
        r#" buildImplicitDependencies="yes""#,
    ] {
        let p = parse_xcscheme_xml(&format!(
            r#"<Scheme><BuildAction parallelizeBuildables="YES"{attr}/></Scheme>"#
        ));
        assert_eq!(p.parse_error, None, "{attr}");
        for use_ in [SchemeUse::Build, SchemeUse::Archive, SchemeUse::Test] {
            assert!(
                guard_items(&p, use_).is_empty(),
                "{attr} ({use_:?}): {:?}",
                guard_items(&p, use_)
            );
        }
    }

    for bad_val in ["NO", "no", "false", "0", "maybe"] {
        let p = parse_xcscheme_xml(&format!(
            r#"<Scheme><BuildAction parallelizeBuildables="YES" buildImplicitDependencies="{bad_val}"/></Scheme>"#
        ));
        assert_eq!(p.parse_error, None, "{bad_val}");
        let want = format!(
            r#"[scheme-build-setting] scheme 'App' sets BuildAction buildImplicitDependencies="{bad_val}""#
        );
        for use_ in [SchemeUse::Build, SchemeUse::Archive, SchemeUse::Test] {
            assert_eq!(
                guard_items(&p, use_),
                [want.as_str()],
                "{bad_val} ({use_:?})"
            );
        }
    }

    // Two `<BuildAction>` elements are malformed and fail closed via `parse_error`.
    let dup_ba = parse_xcscheme_xml(
        r#"<Scheme><BuildAction buildImplicitDependencies="YES"/><BuildAction buildImplicitDependencies="NO"/></Scheme>"#,
    );
    assert!(
        dup_ba
            .parse_error
            .as_deref()
            .is_some_and(|e| e.contains("more than one <BuildAction>")),
        "{:?}",
        dup_ba.parse_error
    );
}

#[test]
fn testable_attr_value_validation_and_fail_closed_is_enabled() {
    // Real Xcode IDEFoundation parses booleans via -[NSString boolValue] ("1", "true", "y" = YES).
    // Non-YES/NO values on TestableReference attrs must fail closed as [test-option].
    let bad_testable_cases = [
        (r#"skipped="1""#, r#"skipped="1""#),
        (r#"skipped="true""#, r#"skipped="true""#),
        (r#"skipped="maybe""#, r#"skipped="maybe""#),
        (
            r#"skipped="NO" useTestSelectionWhitelist="1""#,
            r#"useTestSelectionWhitelist="1""#,
        ),
        (
            r#"skipped="NO" useTestSelectionWhitelist="true""#,
            r#"useTestSelectionWhitelist="true""#,
        ),
        (
            r#"skipped="NO" parallelizable="1""#,
            r#"parallelizable="1""#,
        ),
    ];
    for (attrs, want_attr) in bad_testable_cases {
        let raw = format!(
            r#"<Scheme><BuildAction/><TestAction shouldUseLaunchSchemeArgsEnv="YES"><Testables><TestableReference {attrs}><BuildableReference BlueprintName="AppTests" BuildableName="AppTests.xctest"/></TestableReference></Testables></TestAction></Scheme>"#
        );
        let p = parse_xcscheme_xml(&raw);
        let items = guard_items(&p, SchemeUse::Test);
        assert_eq!(
            items,
            [format!(
                "[test-option] scheme 'App' sets unsupported TestableReference attribute {want_attr}"
            )],
            "{attrs}: {items:?}"
        );
    }

    // Duplicate XML attributes on any element fail closed consistently via `parse_error`
    // regardless of attribute order (including `skipped="YES" skipped="NO"`, `skipped="NO"
    // skipped="YES"`, duplicate `useTestSelectionWhitelist`, and duplicate `isEnabled`).
    let duplicate_attr_cases = [
        (
            r#"<Scheme><BuildAction/><TestAction shouldUseLaunchSchemeArgsEnv="YES"><Testables><TestableReference skipped="YES" skipped="NO"><BuildableReference BlueprintName="AppTests" BuildableName="AppTests.xctest"/></TestableReference></Testables></TestAction></Scheme>"#,
            "duplicate attribute 'skipped' on <TestableReference>",
        ),
        (
            r#"<Scheme><BuildAction/><TestAction shouldUseLaunchSchemeArgsEnv="YES"><Testables><TestableReference skipped="NO" skipped="YES"><BuildableReference BlueprintName="AppTests" BuildableName="AppTests.xctest"/></TestableReference></Testables></TestAction></Scheme>"#,
            "duplicate attribute 'skipped' on <TestableReference>",
        ),
        (
            r#"<Scheme><BuildAction/><TestAction shouldUseLaunchSchemeArgsEnv="YES"><Testables><TestableReference skipped="NO" useTestSelectionWhitelist="NO" useTestSelectionWhitelist="YES"><BuildableReference BlueprintName="AppTests" BuildableName="AppTests.xctest"/><SelectedTests><Test Identifier="AppTests/testOne"/></SelectedTests></TestableReference></Testables></TestAction></Scheme>"#,
            "duplicate attribute 'useTestSelectionWhitelist' on <TestableReference>",
        ),
        (
            r#"<Scheme><BuildAction/><TestAction shouldUseLaunchSchemeArgsEnv="YES"><AdditionalOptions><AdditionalOption key="GuardMalloc" value="" isEnabled="NO" isEnabled="YES"/></AdditionalOptions></TestAction></Scheme>"#,
            "duplicate attribute 'isEnabled' on <AdditionalOption>",
        ),
        (
            r#"<Scheme><BuildAction/><TestAction shouldUseLaunchSchemeArgsEnv="NO"><EnvironmentVariables><EnvironmentVariable key="MODE" value="1" isEnabled="NO" isEnabled="YES"/></EnvironmentVariables></TestAction></Scheme>"#,
            "duplicate attribute 'isEnabled' on <EnvironmentVariable>",
        ),
        (
            r#"<Scheme><BuildAction/><TestAction shouldUseLaunchSchemeArgsEnv="NO"><CommandLineArguments><CommandLineArgument argument="-flag" isEnabled="NO" isEnabled="YES"/></CommandLineArguments></TestAction></Scheme>"#,
            "duplicate attribute 'isEnabled' on <CommandLineArgument>",
        ),
        (
            r#"<Scheme><BuildAction buildImplicitDependencies="YES" buildImplicitDependencies="NO"/></Scheme>"#,
            "duplicate attribute 'buildImplicitDependencies' on <BuildAction>",
        ),
    ];
    for (xml, want_err) in duplicate_attr_cases {
        let p = parse_xcscheme_xml(xml);
        assert_eq!(p.parse_error.as_deref(), Some(want_err), "{xml}");
        for use_ in [SchemeUse::Build, SchemeUse::Archive, SchemeUse::Test] {
            assert_eq!(
                guard_items(&p, use_),
                [format!(
                    "[scheme-action] scheme 'App' could not be parsed: {want_err}"
                )],
                "{xml} ({use_:?})"
            );
        }
    }

    // Malformed XML attributes (unquoted value, bare token before trailing attributes, etc.)
    // MUST record `parse_error` and fail closed as `[scheme-action]` instead of being dropped.
    let malformed_attr_cases = [
        (
            r#"<Scheme><BuildAction/><TestAction shouldUseLaunchSchemeArgsEnv="YES"><Testables><TestableReference skipped=YES><BuildableReference BlueprintName="AppTests" BuildableName="AppTests.xctest"/></TestableReference></Testables></TestAction></Scheme>"#,
            "malformed attribute on <TestableReference>",
        ),
        (
            r#"<Scheme><BuildAction/><TestAction shouldUseLaunchSchemeArgsEnv="YES"><Testables><TestableReference skipped="NO" x skipped="YES"><BuildableReference BlueprintName="AppTests" BuildableName="AppTests.xctest"/></TestableReference></Testables></TestAction></Scheme>"#,
            "malformed attribute on <TestableReference>",
        ),
        (
            r#"<Scheme><BuildAction/><TestAction codeCoverageEnabled="NO" broken enableAddressSanitizer="YES"/></Scheme>"#,
            "malformed attribute on <TestAction>",
        ),
        (
            r#"<Scheme><BuildAction/><TestAction shouldUseLaunchSchemeArgsEnv="YES"><Testables><TestableReference skipped="&bogus;"><BuildableReference BlueprintName="AppTests" BuildableName="AppTests.xctest"/></TestableReference></Testables></TestAction></Scheme>"#,
            "malformed attribute value for 'skipped' on <TestableReference>",
        ),
        (
            r#"<Scheme><BuildAction/><TestAction shouldUseLaunchSchemeArgsEnv="YES"><Testables><TestableReference skipped="a&b"><BuildableReference BlueprintName="AppTests" BuildableName="AppTests.xctest"/></TestableReference></Testables></TestAction></Scheme>"#,
            "malformed attribute value for 'skipped' on <TestableReference>",
        ),
    ];
    for (xml, want_substr) in malformed_attr_cases {
        let p = parse_xcscheme_xml(xml);
        assert!(
            p.parse_error
                .as_deref()
                .is_some_and(|e| e.contains(want_substr)),
            "expected parse_error containing '{want_substr}' for {xml}, got {:?}",
            p.parse_error
        );
        for use_ in [SchemeUse::Build, SchemeUse::Archive, SchemeUse::Test] {
            let items = guard_items(&p, use_);
            assert_eq!(items.len(), 1, "{xml} ({use_:?}): {items:?}");
            assert!(
                items[0].starts_with("[scheme-action] scheme 'App' could not be parsed:")
                    && items[0].contains(want_substr),
                "{xml} ({use_:?}): {items:?}"
            );
        }
    }

    // AdditionalOption: omitted isEnabled, isEnabled="1", and isEnabled="true" all fail closed
    // as enabled; explicit isEnabled="NO" stays disabled.
    for (attr, enabled) in [
        ("", true),
        (r#" isEnabled="1""#, true),
        (r#" isEnabled="true""#, true),
        (r#" isEnabled="NO""#, false),
        (r#" isEnabled="no""#, false),
    ] {
        let raw = format!(
            r#"<Scheme><BuildAction/><TestAction shouldUseLaunchSchemeArgsEnv="YES"><AdditionalOptions><AdditionalOption key="GuardMalloc" value=""{attr}/></AdditionalOptions></TestAction></Scheme>"#
        );
        let p = parse_xcscheme_xml(&raw);
        let items = guard_items(&p, SchemeUse::Test);
        if enabled {
            assert_eq!(
                items,
                ["[test-option] scheme 'App' enables 1 TestAction additional option(s): GuardMalloc"],
                "{attr}"
            );
        } else {
            assert!(items.is_empty(), "{attr}: {items:?}");
        }
    }

    // EnvironmentVariable and CommandLineArgument: omitted isEnabled, "1", and "true" must NOT
    // be silently treated as disabled; only explicit "NO" disables them. Normal keys/args are
    // natively forwarded, while harness-reserved env vars fail closed when enabled.
    for (attr, enabled) in [
        ("", true),
        (r#" isEnabled="1""#, true),
        (r#" isEnabled="true""#, true),
        (r#" isEnabled="NO""#, false),
    ] {
        let raw = format!(
            r#"<Scheme><BuildAction/><TestAction shouldUseLaunchSchemeArgsEnv="NO"><EnvironmentVariables><EnvironmentVariable key="MODE" value="1"{attr}/><EnvironmentVariable key="DYLD_INSERT_LIBRARIES" value="/tmp/bad.dylib"{attr}/></EnvironmentVariables><CommandLineArguments><CommandLineArgument argument="-flag"{attr}/></CommandLineArguments></TestAction></Scheme>"#
        );
        let p = parse_xcscheme_xml(&raw);
        let items = guard_items(&p, SchemeUse::Test);
        if enabled {
            assert_eq!(
                p.test_args_env.environment,
                ["MODE", "DYLD_INSERT_LIBRARIES"]
            );
            assert_eq!(p.test_args_env.arguments, ["-flag"]);
            assert_eq!(
                items,
                ["[test-environment] scheme 'App' sets harness-reserved test environment variable 'DYLD_INSERT_LIBRARIES'"],
                "{attr}"
            );
        } else {
            assert!(p.test_args_env.environment.is_empty());
            assert!(p.test_args_env.arguments.is_empty());
            assert!(items.is_empty(), "{attr}: {items:?}");
        }
    }
}

#[test]
fn launch_action_sanitizers_fail_closed_on_build_only() {
    let attrs = [
        "enableAddressSanitizer",
        "enableASanStackUseAfterReturn",
        "enableMemoryTaggingAddressSanitizer",
        "enableThreadSanitizer",
        "enableUBSanitizer",
    ];
    for attr in attrs {
        // Explicit "NO" passes all uses.
        let off = parse_xcscheme_xml(&format!(
            r#"<Scheme><BuildAction/><TestAction shouldUseLaunchSchemeArgsEnv="YES"/><LaunchAction {attr}="NO"/></Scheme>"#
        ));
        for use_ in [SchemeUse::Build, SchemeUse::Archive, SchemeUse::Test] {
            assert!(
                guard_items(&off, use_).is_empty(),
                "{attr}=NO ({use_:?}): {:?}",
                guard_items(&off, use_)
            );
        }

        // "YES" (and non-"NO" like "1") fails closed on Build, does not flag Test or Archive.
        for val in ["YES", "1"] {
            let on = parse_xcscheme_xml(&format!(
                r#"<Scheme><BuildAction/><TestAction shouldUseLaunchSchemeArgsEnv="YES"/><LaunchAction {attr}="{val}"/></Scheme>"#
            ));
            assert_eq!(
                guard_items(&on, SchemeUse::Build),
                [format!(
                    r#"[scheme-build-setting] scheme 'App' sets LaunchAction sanitizer {attr}="{val}""#
                )],
                "{attr}={val} Build"
            );
            assert!(
                guard_items(&on, SchemeUse::Test).is_empty(),
                "{attr}={val} Test must not inherit LaunchAction sanitizer"
            );
            assert!(
                guard_items(&on, SchemeUse::Archive).is_empty(),
                "{attr}={val} Archive"
            );
        }
    }

    // Duplicate LaunchAction attr fails closed via `parse_error`.
    let dup = parse_xcscheme_xml(
        r#"<Scheme><BuildAction/><LaunchAction enableAddressSanitizer="NO" enableAddressSanitizer="YES"/></Scheme>"#,
    );
    assert_eq!(
        guard_items(&dup, SchemeUse::Build),
        [
            "[scheme-action] scheme 'App' could not be parsed: duplicate attribute 'enableAddressSanitizer' on <LaunchAction>"
        ]
    );
}

#[test]
fn storekit_configuration_ref_is_allowed_only_on_ios_simulator_when_resolvable() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    let proj = repo.join("App.xcodeproj");
    let sdir = proj.join("xcshareddata/xcschemes");
    fs::create_dir_all(&sdir).unwrap();
    fs::write(proj.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();

    let sk_valid = repo.join("Products.storekit");
    fs::write(&sk_valid, r#"{"identifier":"OK"}"#).unwrap();
    let sk_outside = td.path().join("outside.storekit");
    fs::write(&sk_outside, r#"{"identifier":"OUT"}"#).unwrap();

    let write_scheme = |name: &str, body: &str| {
        let p = sdir.join(format!("{name}.xcscheme"));
        fs::write(&p, body).unwrap();
        p
    };

    let valid_scheme = write_scheme(
        "ValidSk",
        r#"<Scheme version="1.7"><BuildAction/><TestAction shouldUseLaunchSchemeArgsEnv="YES"><StoreKitConfigurationFileReference identifier="Products.storekit"/></TestAction></Scheme>"#,
    );
    // Valid confined StoreKit ref on ios-simulator -> PASS!
    assert!(scheme_file_unsupported_inputs_for_platform(
        Some(&valid_scheme),
        Some(&repo),
        SchemeUse::Test,
        Some(ApplePlatform::IosSimulator),
    )
    .is_empty());
    // Valid confined StoreKit ref on macOS -> FAIL CLOSED!
    let mac_issues = scheme_file_unsupported_inputs_for_platform(
        Some(&valid_scheme),
        Some(&repo),
        SchemeUse::Test,
        Some(ApplePlatform::MacOs),
    );
    assert_eq!(mac_issues.len(), 1, "{mac_issues:?}");
    assert_eq!(mac_issues[0].category, "test-option");
    assert!(
        mac_issues[0].item.contains("ios-simulator"),
        "{}",
        mac_issues[0].item
    );

    // Build does not flag TestAction StoreKit ref.
    assert!(scheme_file_unsupported_inputs_for_platform(
        Some(&valid_scheme),
        Some(&repo),
        SchemeUse::Build,
        Some(ApplePlatform::MacOs),
    )
    .is_empty());

    // Missing, escaping, empty, and omitted-shouldUseLaunchSchemeArgsEnv Launch StoreKit refs
    // all fail closed on ios-simulator.
    let missing_scheme = write_scheme(
        "MissingSk",
        r#"<Scheme version="1.7"><BuildAction/><TestAction shouldUseLaunchSchemeArgsEnv="YES"><StoreKitConfigurationFileReference identifier="Missing.storekit"/></TestAction></Scheme>"#,
    );
    let escape_scheme = write_scheme(
        "EscapeSk",
        r#"<Scheme version="1.7"><BuildAction/><TestAction shouldUseLaunchSchemeArgsEnv="YES"><StoreKitConfigurationFileReference identifier="../outside.storekit"/></TestAction></Scheme>"#,
    );
    let empty_scheme = write_scheme(
        "EmptySk",
        r#"<Scheme version="1.7"><BuildAction/><TestAction shouldUseLaunchSchemeArgsEnv="YES"><StoreKitConfigurationFileReference identifier=""/></TestAction></Scheme>"#,
    );
    let ambiguous_launch_sk = write_scheme(
        "AmbiguousLaunchSk",
        r#"<Scheme version="1.7"><BuildAction/><TestAction/><LaunchAction><StoreKitConfigurationFileReference identifier="Products.storekit"/></LaunchAction></Scheme>"#,
    );
    for (label, path, want_substr) in [
        ("missing", &missing_scheme, "could not be resolved"),
        ("escape", &escape_scheme, "could not be resolved"),
        ("empty", &empty_scheme, "could not be resolved"),
        (
            "ambiguous_launch",
            &ambiguous_launch_sk,
            "does not set shouldUseLaunchSchemeArgsEnv to YES or NO for its LaunchAction StoreKit configuration",
        ),
    ] {
        let issues = scheme_file_unsupported_inputs_for_platform(
            Some(path),
            Some(&repo),
            SchemeUse::Test,
            Some(ApplePlatform::IosSimulator),
        );
        assert_eq!(issues.len(), 1, "{label}: {issues:?}");
        assert_eq!(issues[0].category, "test-option", "{label}");
        assert!(
            issues[0].item.contains(want_substr),
            "{label}: expected '{want_substr}' in {}",
            issues[0].item
        );
    }

    // LaunchAction StoreKit ref when shouldUseLaunchSchemeArgsEnv="NO" is NOT active for tests.
    let no_inherit = write_scheme(
        "NoInheritSk",
        r#"<Scheme version="1.7"><BuildAction/><TestAction shouldUseLaunchSchemeArgsEnv="NO"/><LaunchAction><StoreKitConfigurationFileReference identifier="Products.storekit"/></LaunchAction></Scheme>"#,
    );
    assert!(scheme_file_unsupported_inputs_for_platform(
        Some(&no_inherit),
        Some(&repo),
        SchemeUse::Test,
        Some(ApplePlatform::MacOs),
    )
    .is_empty());
}

#[test]
fn parses_custom_build_configurations_from_xcscheme_and_pbxproj_default() {
    let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion = "1600" version = "1.7">
   <TestAction buildConfiguration = "DevDebug" shouldUseLaunchSchemeArgsEnv = "YES">
   </TestAction>
   <LaunchAction buildConfiguration = "Staging">
      <BuildableProductRunnable>
         <BuildableReference BuildableName = "Demo.app" BlueprintName = "Demo" ReferencedContainer = "container:Demo.xcodeproj" />
      </BuildableProductRunnable>
   </LaunchAction>
   <ProfileAction buildConfiguration = "StagingProfile" />
   <AnalyzeAction buildConfiguration = "DevDebug" />
   <ArchiveAction buildConfiguration = "ProdRelease" revealArchiveInOrganizer = "YES" />
</Scheme>"#;
    let parsed = parse_xcscheme_xml(xml);
    assert_eq!(parsed.launch_configuration.as_deref(), Some("Staging"));
    assert_eq!(parsed.test_configuration.as_deref(), Some("DevDebug"));
    assert_eq!(parsed.archive_configuration.as_deref(), Some("ProdRelease"));
    assert_eq!(
        parsed.profile_configuration.as_deref(),
        Some("StagingProfile")
    );
    assert_eq!(parsed.analyze_configuration.as_deref(), Some("DevDebug"));

    let cfgs = parse_xcscheme_configurations(xml);
    assert_eq!(cfgs, parsed.build_configurations());

    let td = tempfile::tempdir().unwrap();
    let proj = td.path().join("Demo.xcodeproj");
    fs::create_dir_all(proj.join("xcshareddata/xcschemes")).unwrap();
    fs::write(proj.join("xcshareddata/xcschemes/Demo.xcscheme"), xml).unwrap();
    fs::write(
        proj.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
  objects = {
    T_CL = { isa = XCConfigurationList; buildConfigurations = (C1); defaultConfigurationName = TargetOnly; };
    P_CL = { isa = XCConfigurationList; buildConfigurations = (C1, C2); defaultConfigurationName = "CustomDefault"; };
    PROJ = { isa = PBXProject; buildConfigurationList = P_CL /* Build configuration list for PBXProject */; targets = (); };
  };
}
"#,
    )
    .unwrap();

    assert_eq!(
        resolve_scheme_default_configuration(&proj, Some("Demo"), false, false, None).as_deref(),
        Some("Staging")
    );
    assert_eq!(
        resolve_scheme_default_configuration(&proj, Some("Demo"), true, false, None).as_deref(),
        Some("DevDebug")
    );
    assert_eq!(
        resolve_scheme_default_configuration(&proj, Some("Demo"), false, true, None).as_deref(),
        Some("ProdRelease")
    );
    assert_eq!(
        resolve_scheme_default_configuration(&proj, Some("Missing"), false, false, None).as_deref(),
        Some("CustomDefault")
    );
    assert_eq!(
        resolve_scheme_default_configuration(&proj, None, false, false, None).as_deref(),
        Some("CustomDefault")
    );
}

#[test]
fn deprioritizes_appex_excludes_pods_and_scores_stem_and_platform() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    let proj = root.join("NetNewsWire.xcodeproj");
    let sdir = proj.join("xcshareddata/xcschemes");
    fs::create_dir_all(&sdir).unwrap();
    fs::write(proj.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();

    let app_xml = |bp: &str, app: &str| {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction><BuildActionEntries>
    <BuildActionEntry buildForRunning="YES" buildForArchiving="YES">
      <BuildableReference BlueprintName="{bp}" BuildableName="{app}" ReferencedContainer="container:NetNewsWire.xcodeproj" />
    </BuildActionEntry>
  </BuildActionEntries></BuildAction>
  <LaunchAction buildConfiguration="Debug"><BuildableProductRunnable>
    <BuildableReference BlueprintName="{bp}" BuildableName="{app}" ReferencedContainer="container:NetNewsWire.xcodeproj" />
  </BuildableProductRunnable></LaunchAction>
</Scheme>"#
        )
    };
    let ext_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction><BuildActionEntries>
    <BuildActionEntry buildForRunning="YES" buildForArchiving="YES">
      <BuildableReference BlueprintName="AAAWidgetExtension" BuildableName="AAAWidgetExtension.appex" ReferencedContainer="container:NetNewsWire.xcodeproj" />
    </BuildActionEntry>
    <BuildActionEntry buildForRunning="YES" buildForArchiving="YES">
      <BuildableReference BlueprintName="NetNewsWire-iOS" BuildableName="NetNewsWire.app" ReferencedContainer="container:NetNewsWire.xcodeproj" />
    </BuildActionEntry>
  </BuildActionEntries></BuildAction>
  <LaunchAction buildConfiguration="Debug"><BuildableProductRunnable>
    <BuildableReference BlueprintName="NetNewsWire-iOS" BuildableName="NetNewsWire.app" ReferencedContainer="container:NetNewsWire.xcodeproj" />
  </BuildableProductRunnable></LaunchAction>
</Scheme>"#;

    fs::write(sdir.join("AAAWidgetExtension.xcscheme"), ext_xml).unwrap();
    fs::write(
        sdir.join("NetNewsWire-Beta.xcscheme"),
        app_xml("NetNewsWire-iOS", "NetNewsWire.app"),
    )
    .unwrap();
    fs::write(
        sdir.join("NetNewsWire-macOS.xcscheme"),
        app_xml("NetNewsWire-macOS", "NetNewsWire.app"),
    )
    .unwrap();
    fs::write(
        sdir.join("NetNewsWire-iOS.xcscheme"),
        app_xml("NetNewsWire-iOS", "NetNewsWire.app"),
    )
    .unwrap();

    let args = vec!["-project".to_string(), "NetNewsWire.xcodeproj".to_string()];
    let ios_apps = discover_shared_app_schemes_in_container_for_platform(
        root,
        &args,
        Some(ApplePlatform::IosSimulator),
    );
    assert_eq!(
        ios_apps.first().map(String::as_str),
        Some("NetNewsWire-iOS")
    );
    assert!(
        !ios_apps.contains(&"AAAWidgetExtension".to_string()),
        ".appex scheme must NOT be classified as a primary .app scheme: {ios_apps:?}"
    );

    let mac_apps = discover_shared_app_schemes_in_container_for_platform(
        root,
        &args,
        Some(ApplePlatform::MacOs),
    );
    assert_eq!(
        mac_apps.first().map(String::as_str),
        Some("NetNewsWire-macOS")
    );

    let all = discover_shared_schemes_in_container_for_platform(
        root,
        &args,
        Some(ApplePlatform::IosSimulator),
    );
    assert_eq!(all.first().map(String::as_str), Some("NetNewsWire-iOS"));
    assert_eq!(all.last().map(String::as_str), Some("AAAWidgetExtension"));

    // Pods.xcodeproj must be excluded even when passed directly or inside a workspace.
    let pods = root.join("Pods/Pods.xcodeproj");
    fs::create_dir_all(pods.join("xcshareddata/xcschemes")).unwrap();
    fs::write(
        pods.join("xcshareddata/xcschemes/PodsApp.xcscheme"),
        app_xml("PodsApp", "PodsApp.app"),
    )
    .unwrap();
    let pods_args = vec!["-project".to_string(), "Pods/Pods.xcodeproj".to_string()];
    assert!(discover_shared_schemes_in_container(root, &pods_args).is_empty());
    assert!(discover_shared_app_schemes_in_container(root, &pods_args).is_empty());

    // Symlink, oversized (> 2 MiB), and non-UTF-8 entries in `xcshareddata/xcschemes/` must
    // not be read unbounded or classified as valid `.app` schemes by the pre-guard discovery
    // reader (`collect_shared_schemes_split`).
    let outside = td.path().join("outside.xcscheme");
    fs::write(&outside, app_xml("OutsideApp", "OutsideApp.app")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, sdir.join("Symlinked.xcscheme")).unwrap();
    let big = format!(
        "{}{}",
        app_xml("HugeApp", "HugeApp.app"),
        " ".repeat((guard::MAX_SCHEME_FILE_BYTES as usize) + 16)
    );
    fs::write(sdir.join("Oversized.xcscheme"), big).unwrap();
    fs::write(sdir.join("NonUtf8.xcscheme"), [0xff, 0xfe, 0x00]).unwrap();
    let apps_after = discover_shared_app_schemes_in_container_for_platform(
        root,
        &args,
        Some(ApplePlatform::IosSimulator),
    );
    for rejected in ["Symlinked", "Oversized", "NonUtf8"] {
        assert!(
            !apps_after.contains(&rejected.to_string()),
            "bounded pre-guard scheme discovery must not parse {rejected}: {apps_after:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn workspace_discovery_does_not_escape_src_dir_via_symlinked_subdir() {
    use std::os::unix::fs::symlink;

    let td = tempfile::tempdir().unwrap();
    let src_dir = td.path().join("repo");
    let outside = td.path().join("outside");
    let ext_ws = outside.join("App.xcworkspace");
    let ext_proj = outside.join("Secret.xcodeproj");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(ext_ws.join("xcshareddata/xcschemes")).unwrap();
    fs::create_dir_all(ext_proj.join("xcshareddata/xcschemes")).unwrap();
    fs::write(
        ext_ws.join("contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version="1.0">
   <FileRef location="group:Secret.xcodeproj"></FileRef>
</Workspace>
"#,
    )
    .unwrap();
    let secret_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction parallelizeBuildables="YES">
    <BuildActionEntries>
      <BuildActionEntry buildForRunning="YES" buildForArchiving="YES">
        <BuildableReference BlueprintName="Secret" BuildableName="Secret.app" ReferencedContainer="container:Secret.xcodeproj"/>
      </BuildActionEntry>
    </BuildActionEntries>
  </BuildAction>
</Scheme>"#;
    fs::write(
        ext_ws.join("xcshareddata/xcschemes/SecretWsScheme.xcscheme"),
        secret_xml,
    )
    .unwrap();
    fs::write(
        ext_proj.join("xcshareddata/xcschemes/SecretProjScheme.xcscheme"),
        secret_xml,
    )
    .unwrap();

    symlink(&outside, src_dir.join("ios")).unwrap();
    let args = vec!["-workspace".to_string(), "ios/App.xcworkspace".to_string()];
    assert!(
        discover_shared_schemes_in_container(&src_dir, &args).is_empty(),
        "symlinked subdir escaping src_dir must not read outside workspace or schemes"
    );
    assert!(discover_shared_app_schemes_in_container(&src_dir, &args).is_empty());
}

#[cfg(unix)]
#[test]
fn project_and_sibling_discovery_confine_pbxproj_reject_fifos_and_skip_escaping_siblings() {
    use std::os::unix::fs::symlink;
    use std::time::Duration;
    use xcloom_test_support::{hang_guard, mkfifo};

    let td = tempfile::tempdir().unwrap();
    let src_dir = td.path().join("repo");
    let outside = td.path().join("outside");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let pbx_fixture = |default_cfg: &str, app_name: &str| {
        format!(
            r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	objectVersion = 56;
	objects = {{
		1111 = {{
			isa = PBXNativeTarget;
			name = {app_name};
			productType = "com.apple.product-type.application";
		}};
		2222 = {{
			isa = XCConfigurationList;
			defaultConfigurationName = {default_cfg};
		}};
	}};
	rootObject = 3333;
}}
"#
        )
    };

    // 1. `-project ios/App.xcodeproj` where `ios -> outside` has a `project.pbxproj` (and no
    //    shared `.xcscheme` files) must NOT leak application targets through the fallback reader.
    let ext_app = outside.join("App.xcodeproj");
    fs::create_dir_all(&ext_app).unwrap();
    fs::write(
        ext_app.join("project.pbxproj"),
        pbx_fixture("OutsideStage", "OutsideApp"),
    )
    .unwrap();
    symlink(&outside, src_dir.join("ios")).unwrap();
    let escaped_proj_args = vec!["-project".to_string(), "ios/App.xcodeproj".to_string()];
    let leaked = discover_shared_schemes_in_container(&src_dir, &escaped_proj_args);
    assert!(
        leaked.is_empty(),
        "symlinked ios/App.xcodeproj outside src_dir must not leak project.pbxproj targets: {leaked:?}"
    );
    assert_eq!(
        resolve_scheme_default_configuration(
            &src_dir.join("ios/App.xcodeproj"),
            None,
            false,
            false,
            Some(&src_dir),
        ),
        None
    );

    // 2. FIFO `project.pbxproj` must fail closed without hanging in both
    //    `discover_shared_schemes_in_container` and `resolve_scheme_default_configuration`.
    let fifo_proj = src_dir.join("FifoApp.xcodeproj");
    fs::create_dir_all(&fifo_proj).unwrap();
    mkfifo(&fifo_proj.join("project.pbxproj"));
    let fifo_args = vec!["-project".to_string(), "FifoApp.xcodeproj".to_string()];
    let (sd1, fa1) = (src_dir.clone(), fifo_args.clone());
    let fifo_schemes = hang_guard(
        Duration::from_secs(30),
        "discover_shared_schemes_in_container on FIFO project.pbxproj",
        move || discover_shared_schemes_in_container(&sd1, &fa1),
    );
    assert!(fifo_schemes.is_empty(), "{fifo_schemes:?}");

    let (fp1, sd2) = (fifo_proj.clone(), src_dir.clone());
    let fifo_cfg = hang_guard(
        Duration::from_secs(30),
        "resolve_scheme_default_configuration on FIFO project.pbxproj",
        move || resolve_scheme_default_configuration(&fp1, None, false, false, Some(&sd2)),
    );
    assert_eq!(fifo_cfg, None);

    // Also cover the workspace `project.pbxproj` FIFO path inside `resolve_scheme_default_configuration`.
    let fifo_ws = src_dir.join("FifoWs.xcworkspace");
    fs::create_dir_all(&fifo_ws).unwrap();
    fs::write(
        fifo_ws.join("contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version="1.0">
   <FileRef location="group:FifoApp.xcodeproj"></FileRef>
</Workspace>
"#,
    )
    .unwrap();
    let (fw1, sd3) = (fifo_ws.clone(), src_dir.clone());
    let fifo_ws_cfg = hang_guard(
        Duration::from_secs(30),
        "resolve_scheme_default_configuration on workspace with FIFO member project.pbxproj",
        move || resolve_scheme_default_configuration(&fw1, None, false, false, Some(&sd3)),
    );
    assert_eq!(fifo_ws_cfg, None);

    // 3. Symlinked sibling `EvilSibling.xcodeproj -> outside/EvilSibling.xcodeproj` next to a real
    //    in-root `Empty.xcworkspace` must NOT leak external schemes or `project.pbxproj` targets.
    let sib_repo = td.path().join("sib_repo");
    let sib_ws = sib_repo.join("Empty.xcworkspace");
    let ext_sib = outside.join("EvilSibling.xcodeproj");
    fs::create_dir_all(&sib_ws).unwrap();
    fs::create_dir_all(ext_sib.join("xcshareddata/xcschemes")).unwrap();
    fs::write(
        sib_ws.join("contents.xcworkspacedata"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Workspace version="1.0">
</Workspace>
"#,
    )
    .unwrap();
    fs::write(
        ext_sib.join("project.pbxproj"),
        pbx_fixture("EvilStage", "EvilApp"),
    )
    .unwrap();
    let evil_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version="1.7">
  <BuildAction parallelizeBuildables="YES">
    <BuildActionEntries>
      <BuildActionEntry buildForRunning="YES" buildForArchiving="YES">
        <BuildableReference BlueprintName="EvilApp" BuildableName="EvilApp.app" ReferencedContainer="container:EvilSibling.xcodeproj"/>
      </BuildActionEntry>
    </BuildActionEntries>
  </BuildAction>
</Scheme>"#;
    fs::write(
        ext_sib.join("xcshareddata/xcschemes/EvilSiblingScheme.xcscheme"),
        evil_xml,
    )
    .unwrap();
    symlink(&ext_sib, sib_repo.join("EvilSibling.xcodeproj")).unwrap();

    let sib_args = vec!["-workspace".to_string(), "Empty.xcworkspace".to_string()];
    let sib_schemes = discover_shared_schemes_in_container(&sib_repo, &sib_args);
    assert!(
        sib_schemes.is_empty(),
        "symlinked sibling .xcodeproj escaping src_dir must not leak external schemes or targets: {sib_schemes:?}"
    );
    assert!(discover_shared_app_schemes_in_container(&sib_repo, &sib_args).is_empty());
}

#[test]
fn trusted_build_allows_build_action_shell_scripts_but_fails_closed_on_untrusted_or_non_shell() {
    let shell_scheme = format!(
        r#"<Scheme version="1.7"><BuildAction>{}{}</BuildAction></Scheme>"#,
        shell_action("PreActions", "Pre"),
        shell_action("PostActions", "Post"),
    );
    let parsed_shell = parse_xcscheme_xml(&shell_scheme);
    assert!(
        scheme_unsupported_inputs_for_build(&parsed_shell, "App", SchemeUse::Build, true)
            .is_empty(),
        "trusted build must allow BuildAction PreActions/PostActions ShellScriptAction"
    );
    assert_eq!(
        scheme_unsupported_inputs_for_build(&parsed_shell, "App", SchemeUse::Build, false).len(),
        2,
        "untrusted build must still reject BuildAction ShellScriptAction"
    );

    let email_scheme = r#"<Scheme version="1.7"><BuildAction><PostActions><ExecutionAction ActionType="Xcode.IDEStandardExecutionActionsCore.ExecutionActionType.SendEmailAction"><ActionContent title="Notify"/></ExecutionAction></PostActions></BuildAction></Scheme>"#;
    let parsed_email = parse_xcscheme_xml(email_scheme);
    let email_issues =
        scheme_unsupported_inputs_for_build(&parsed_email, "App", SchemeUse::Build, true);
    assert_eq!(
        email_issues.len(),
        1,
        "non-ShellScriptAction (SendEmailAction) must remain fail-closed in trusted build mode: {email_issues:?}"
    );
    let untrusted_email_issues =
        scheme_unsupported_inputs_for_build(&parsed_email, "App", SchemeUse::Build, false);
    assert_eq!(
        untrusted_email_issues.len(),
        1,
        "non-ShellScriptAction (SendEmailAction) must ALSO remain fail-closed in untrusted build mode: {untrusted_email_issues:?}"
    );
    let untrusted_arch_email_issues =
        scheme_unsupported_inputs_for_build(&parsed_email, "App", SchemeUse::Archive, false);
    assert_eq!(
        untrusted_arch_email_issues.len(),
        1,
        "SendEmailAction must also fail closed in untrusted archive mode: {untrusted_arch_email_issues:?}"
    );

    let archive_scheme = format!(
        r#"<Scheme version="1.7"><BuildAction>{}</BuildAction><ArchiveAction>{}</ArchiveAction></Scheme>"#,
        shell_action("PreActions", "BuildPre"),
        shell_action("PostActions", "ArchivePost"),
    );
    let parsed_arch = parse_xcscheme_xml(&archive_scheme);
    let arch_issues =
        scheme_unsupported_inputs_for_build(&parsed_arch, "App", SchemeUse::Archive, true);
    assert_eq!(
        arch_issues.len(),
        1,
        "ArchiveAction post-action must stay fail-closed while BuildAction pre-action is allowed: {arch_issues:?}"
    );
    assert!(arch_issues[0].item.contains("ArchivePost"));
}
