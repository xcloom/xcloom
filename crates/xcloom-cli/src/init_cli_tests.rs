use super::*;

#[test]
fn init_names_the_app_sets_workspace_root_and_ignores_the_generator_stamp() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path().join("factory");
    let ios = root.join("apps/demo/ios");
    let proj = ios.join("Demo.xcodeproj");
    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(root.join(".git")).unwrap();
    fs::create_dir_all(root.join("packages/Core")).unwrap();
    fs::write(
        root.join("packages/Core/Package.swift"),
        "// swift-tools-version:5.9\n",
    )
    .unwrap();
    fs::write(ios.join("project.yml"), "name: Demo\n").unwrap();
    fs::write(
            proj.join("project.pbxproj"),
            "AA = { isa = PBXNativeTarget; name = Demo; productType = \"com.apple.product-type.application\"; };\n\
             BB = {\n\tisa = XCLocalSwiftPackageReference;\n\trelativePath = ../../../packages/Core;\n};\n",
        )
        .unwrap();
    fs::write(ios.join(".gitignore"), "build/").unwrap();
    run_init(
        &ios,
        &InitOptions {
            github_actions: false,
            force: false,
            lsp: false,
            merge_drivers: false,
            scheme: None,
            no_generate: true,
            json: false,
        },
    )
    .unwrap();
    let cfg: Value =
        serde_json::from_str(&fs::read_to_string(ios.join(".xcloom.json")).unwrap()).unwrap();
    assert_eq!(cfg["name"], "Demo", "{cfg}");
    assert_eq!(cfg["workspace_root"], "../../..", "{cfg}");
    assert!(
        cfg.get("export").is_none(),
        "init must omit export.upload_symbols=false so archive/testflight default to true: {cfg}"
    );
    assert!(cfg["export"].get("internal_only").is_none(), "{cfg}");
    assert_eq!(
        fs::read_to_string(ios.join(".gitignore")).unwrap(),
        "build/\n\n# XCLoom local state\n.xcloom/\n.xcloom-gen-stamp\n"
    );
    // A second run does not add the line twice.
    run_init(
        &ios,
        &InitOptions {
            github_actions: false,
            force: true,
            lsp: false,
            merge_drivers: false,
            scheme: None,
            no_generate: true,
            json: false,
        },
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(ios.join(".gitignore"))
            .unwrap()
            .matches(".xcloom-gen-stamp")
            .count(),
        1
    );
}

#[test]
fn init_falls_back_to_pbxproj_app_target_and_rejects_partial_element_workspace() {
    let td = tempfile::tempdir().unwrap();

    // 1. SampleComponentLibraryApp pattern: no xcschemes dir, valid project.pbxproj app target.
    let sample_repo = td.path().join("SampleComponentLibraryApp");
    let proj = sample_repo.join("SampleComponentLibraryApp.xcodeproj");
    fs::create_dir_all(&proj).unwrap();
    fs::write(
            proj.join("project.pbxproj"),
            "AA = { isa = PBXNativeTarget; name = SampleComponentLibraryApp; productType = \"com.apple.product-type.application\"; };\n",
        )
        .unwrap();
    run_init(
        &sample_repo,
        &InitOptions {
            github_actions: false,
            force: true,
            lsp: false,
            merge_drivers: false,
            scheme: None,
            no_generate: true,
            json: false,
        },
    )
    .unwrap();
    let cfg: Value =
        serde_json::from_str(&fs::read_to_string(sample_repo.join(".xcloom.json")).unwrap())
            .unwrap();
    assert_eq!(cfg["project"], "SampleComponentLibraryApp.xcodeproj");
    assert_eq!(cfg["scheme"], "SampleComponentLibraryApp");

    // 2. element-ios pattern: partial Riot.xcworkspace + partial Riot.xcodeproj + project.yml + Podfile.
    let el_repo = td.path().join("element-ios");
    fs::create_dir_all(el_repo.join("Riot.xcworkspace/xcshareddata/swiftpm")).unwrap();
    fs::create_dir_all(el_repo.join("Riot.xcodeproj/xcshareddata/xcschemes")).unwrap();
    fs::write(
        el_repo.join("Riot.xcodeproj/xcshareddata/xcschemes/Riot.xcscheme"),
        "<Scheme/>\n",
    )
    .unwrap();
    fs::write(el_repo.join("project.yml"), "name: Riot\n").unwrap();
    fs::write(el_repo.join("Podfile"), "platform :ios, '16.0'\n").unwrap();

    let err = run_init(
        &el_repo,
        &InitOptions {
            github_actions: false,
            force: true,
            lsp: false,
            merge_drivers: false,
            scheme: None,
            no_generate: true,
            json: false,
        },
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("contents.xcworkspacedata")
            && err.contains("xcodegen generate")
            && err.contains("pod install"),
        "expected actionable partial-container error, got: {err}"
    );
}

#[test]
fn init_returns_typed_cli_errors_protects_existing_workflow_and_pins_release_without_token_argv() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("DemoApp");
    fs::create_dir_all(repo.join("DemoApp.xcodeproj/xcshareddata/xcschemes")).unwrap();
    fs::write(
        repo.join("DemoApp.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{}\n",
    )
    .unwrap();
    fs::write(
        repo.join("DemoApp.xcodeproj/xcshareddata/xcschemes/DemoApp.xcscheme"),
        "<Scheme/>\n",
    )
    .unwrap();

    // Pre-existing workflow must NOT be overwritten when `--force` is false, and `.xcloom.json`
    // must not be half-written either.
    let wf_path = repo.join(".github/workflows/xcloom.yml");
    fs::create_dir_all(wf_path.parent().unwrap()).unwrap();
    fs::write(&wf_path, "# custom workflow\n").unwrap();

    let wf_err = run_init(
        &repo,
        &InitOptions {
            github_actions: true,
            force: false,
            lsp: false,
            merge_drivers: false,
            scheme: None,
            no_generate: true,
            json: false,
        },
    )
    .unwrap_err();
    assert_eq!(crate::output::error_code(&wf_err), "workflow_exists");
    assert_eq!(fs::read_to_string(&wf_path).unwrap(), "# custom workflow\n");
    assert!(!repo.join(".xcloom.json").exists());

    // With `--force`, both `.xcloom.json` and `.github/workflows/xcloom.yml` are written,
    // using XCLoom's pinned OIDC GitHub Action without `curl | sh` or `--token`.
    run_init(
        &repo,
        &InitOptions {
            github_actions: true,
            force: true,
            lsp: false,
            merge_drivers: false,
            scheme: None,
            no_generate: true,
            json: false,
        },
    )
    .unwrap();
    let wf = fs::read_to_string(&wf_path).unwrap();
    assert!(
        wf.contains(&format!(
            "uses: xcloom/xcloom/deploy/github-actions/xcloom@{XCLOOM_WORKFLOW_VERSION}"
        )),
        "workflow must pin release version {XCLOOM_WORKFLOW_VERSION}:\n{wf}"
    );
    assert!(
        wf.contains("contents: read") && wf.contains("id-token: write"),
        "workflow must request OIDC id-token: write permission:\n{wf}"
    );
    assert!(
        wf.contains("url: https://cloud.xcloom.dev")
            && wf.contains("oidc: auto")
            && wf.contains("scheme: DemoApp"),
        "workflow must configure cloud.xcloom.dev OIDC and detected scheme:\n{wf}"
    );
    assert!(
        !wf.contains("curl ") && !wf.contains("install.sh"),
        "workflow must not use legacy curl | sh installer:\n{wf}"
    );
    assert!(
        !wf.contains("secrets.XCLOOM_TOKEN") && !wf.contains("--token"),
        "workflow must use OIDC rather than manual XCLOOM_TOKEN / --token:\n{wf}"
    );

    // Re-running without `--force` keeps the existing `.xcloom.json` byte for byte.
    let cfg_before = fs::read(repo.join(".xcloom.json")).unwrap();
    run_init(
        &repo,
        &InitOptions {
            github_actions: false,
            force: false,
            lsp: false,
            merge_drivers: false,
            scheme: None,
            no_generate: true,
            json: false,
        },
    )
    .unwrap();
    assert_eq!(fs::read(repo.join(".xcloom.json")).unwrap(), cfg_before);
}

#[test]
fn init_detects_team_id_in_subproject_and_monorepo_and_reports_missing_generated_project() {
    let td = tempfile::tempdir().unwrap();

    // 1. Bug #8: React Native / Flutter `ios/*.xcodeproj` subproject team_id discovery.
    let rn_repo = td.path().join("RnApp");
    let rn_proj = rn_repo.join("ios/RnApp.xcodeproj");
    fs::create_dir_all(rn_proj.join("xcshareddata/xcschemes")).unwrap();
    fs::write(
            rn_proj.join("project.pbxproj"),
            "AA = { isa = PBXNativeTarget; name = RnApp; productType = \"com.apple.product-type.application\"; };\n\t\t\t\tDEVELOPMENT_TEAM = ABC123DEF4;\n",
        )
        .unwrap();
    fs::write(
        rn_proj.join("xcshareddata/xcschemes/RnApp.xcscheme"),
        "<Scheme/>\n",
    )
    .unwrap();
    run_init(
        &rn_repo,
        &InitOptions {
            github_actions: false,
            force: true,
            lsp: false,
            merge_drivers: false,
            scheme: None,
            no_generate: true,
            json: false,
        },
    )
    .unwrap();
    let rn_cfg: Value =
        serde_json::from_str(&fs::read_to_string(rn_repo.join(".xcloom.json")).unwrap()).unwrap();
    assert_eq!(rn_cfg["team_id"], json!("ABC123DEF4"));

    // 2. Bug #8: Depth-2 monorepo subproject (`firefox-ios/Client.xcodeproj`).
    let mono_repo = td.path().join("MonoRepo");
    let mono_proj = mono_repo.join("firefox-ios/Client.xcodeproj");
    fs::create_dir_all(mono_proj.join("xcshareddata/xcschemes")).unwrap();
    fs::write(
            mono_proj.join("project.pbxproj"),
            "BB = { isa = PBXNativeTarget; name = Client; productType = \"com.apple.product-type.application\"; };\n\t\t\t\tDEVELOPMENT_TEAM = \"9XYZ876543\";\n",
        )
        .unwrap();
    fs::write(
        mono_proj.join("xcshareddata/xcschemes/Client.xcscheme"),
        "<Scheme/>\n",
    )
    .unwrap();
    run_init(
        &mono_repo,
        &InitOptions {
            github_actions: false,
            force: true,
            lsp: false,
            merge_drivers: false,
            scheme: None,
            no_generate: true,
            json: false,
        },
    )
    .unwrap();
    let mono_cfg: Value =
        serde_json::from_str(&fs::read_to_string(mono_repo.join(".xcloom.json")).unwrap()).unwrap();
    assert_eq!(mono_cfg["team_id"], json!("9XYZ876543"));

    // 3. Bug #10: `xcloom init --no-generate` with `project.yml` and no generated project
    // emits `missing_generated_project` instead of `scheme_not_detected`.
    let gen_repo = td.path().join("XcodeGenOnly");
    fs::create_dir_all(&gen_repo).unwrap();
    fs::write(gen_repo.join("project.yml"), "name: GenOnly\n").unwrap();
    let err = run_init(
        &gen_repo,
        &InitOptions {
            github_actions: false,
            force: true,
            lsp: false,
            merge_drivers: false,
            scheme: None,
            no_generate: true,
            json: false,
        },
    )
    .unwrap_err();
    assert_eq!(crate::output::error_code(&err), "missing_generated_project");
}

#[test]
fn init_reports_typed_errors_with_remediation_for_missing_or_file_repo_path() {
    let td = tempfile::tempdir().unwrap();
    let opts = InitOptions {
        github_actions: false,
        force: false,
        lsp: false,
        merge_drivers: false,
        scheme: None,
        no_generate: true,
        json: true,
    };

    let missing = td.path().join("does-not-exist");
    let missing_err = run_init(&missing, &opts).unwrap_err();
    assert_eq!(crate::output::error_code(&missing_err), "repo_not_found");
    assert!(
        missing_err.to_string().contains("--repo"),
        "missing repo error must suggest --repo remediation: {missing_err}"
    );

    let file_path = td.path().join("not-a-dir.txt");
    fs::write(&file_path, "hello").unwrap();
    let file_err = run_init(&file_path, &opts).unwrap_err();
    assert_eq!(crate::output::error_code(&file_err), "invalid_repo");
    assert!(
        file_err.to_string().contains("not a directory"),
        "file repo error must explain path is not a directory: {file_err}"
    );
}

#[test]
fn init_claude_hook_merges_non_destructively_and_is_idempotent() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("HookApp");
    fs::create_dir_all(repo.join("HookApp.xcodeproj/xcshareddata/xcschemes")).unwrap();
    fs::write(
        repo.join("HookApp.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{}\n",
    )
    .unwrap();
    fs::write(
        repo.join("HookApp.xcodeproj/xcshareddata/xcschemes/HookApp.xcscheme"),
        "<Scheme/>\n",
    )
    .unwrap();

    // Pre-populate `.claude/settings.local.json` with existing user keys and hooks.
    let settings_path = repo.join(".claude/settings.local.json");
    let command = claude_hook_command(None);
    assert_eq!(command, "xcloom __agent-hook");
    fs::create_dir_all(settings_path.parent().unwrap()).unwrap();
    fs::write(
        &settings_path,
        serde_json::to_string_pretty(&json!({
            "model": "claude-sonnet-4-6",
            "permissions": {
                "allow": ["Bash(git status)"]
            },
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [{ "type": "command", "command": "echo pre" }]
                    }
                ],
                "PostToolUse": [
                    {
                        "matcher": "Write",
                        "hooks": [{ "type": "command", "command": "echo user-post" }]
                    }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let opts = InitOptions {
        github_actions: false,
        force: true,
        lsp: false,
        merge_drivers: false,
        scheme: None,
        no_generate: true,
        json: false,
    };
    let orig_text = fs::read_to_string(&settings_path).unwrap();
    run_init_with_claude_hook(&repo, &opts, true).unwrap();

    let merged: Value = serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
    assert_eq!(merged["model"], "claude-sonnet-4-6");
    assert_eq!(merged["permissions"]["allow"][0], "Bash(git status)");
    assert_eq!(
        merged["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
        "echo pre"
    );
    let post = merged["hooks"]["PostToolUse"].as_array().unwrap();
    assert_eq!(
        post.len(),
        2,
        "must preserve existing PostToolUse hook and append XCLoom hook"
    );
    assert_eq!(post[0]["hooks"][0]["command"], "echo user-post");
    assert_eq!(post[1]["matcher"], CLAUDE_POST_TOOL_USE_MATCHER);
    assert_eq!(
        post[1]["hooks"][0]["command"].as_str(),
        Some(command.as_str())
    );
    // Key order is kept and the previous file is backed up.
    let text = fs::read_to_string(&settings_path).unwrap();
    let order = |t: &str| {
        let mut keys = ["\"model\"", "\"permissions\"", "\"hooks\""];
        keys.sort_by_key(|k| t.find(k).unwrap());
        keys
    };
    assert_eq!(order(&text), order(&orig_text));
    let backups = || {
        fs::read_dir(repo.join(".claude"))
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("settings.local.json.xcloom-backup-")
            })
            .count()
    };
    assert_eq!(backups(), 1);

    // Re-running must be idempotent (no duplicate PostToolUse entries, no second backup).
    run_init_with_claude_hook(&repo, &opts, true).unwrap();
    assert_eq!(backups(), 1);
    let merged_again: Value =
        serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
    assert_eq!(
        merged_again["hooks"]["PostToolUse"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    // The same command also runs on UserPromptSubmit (unread device feedback), with no
    // matcher, once.
    let prompt = merged_again["hooks"]["UserPromptSubmit"]
        .as_array()
        .unwrap();
    assert_eq!(prompt.len(), 1, "{prompt:?}");
    assert!(prompt[0].get("matcher").is_none());
    assert_eq!(
        prompt[0]["hooks"][0]["command"].as_str(),
        Some(command.as_str())
    );

    // Legacy `xcloom hot --reload --quiet` / `hot --hook` entries and the same hook through
    // another binary path are replaced in place.
    fs::write(
            &settings_path,
            serde_json::to_string_pretty(&json!({
                "hooks": {
                    "PostToolUse": [
                        {
                            "matcher": "Edit|Write|MultiEdit",
                            "hooks": [{
                                "type": "command",
                                "command": "if [ -f .xcloom.json ]; then xcloom hot --reload --quiet 2>/dev/null || true; fi"
                            }]
                        }
                    ]
                }
            }))
            .unwrap(),
        )
        .unwrap();
    let moved = claude_hook_command(Some(Path::new("/opt/x y/xcloom")));
    assert_eq!(moved, "'/opt/x y/xcloom' __agent-hook");
    for cmd in [command.as_str(), moved.as_str()] {
        install_claude_hooks(&repo, cmd).unwrap();
        let upgraded: Value =
            serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
        let up_post = upgraded["hooks"]["PostToolUse"].as_array().unwrap();
        assert_eq!(
            up_post.len(),
            1,
            "an XCLoom entry must be replaced in place"
        );
        assert_eq!(up_post[0]["hooks"][0]["command"].as_str(), Some(cmd));
        let up_prompt = upgraded["hooks"]["UserPromptSubmit"].as_array().unwrap();
        assert_eq!(up_prompt.len(), 1, "{up_prompt:?}");
        assert_eq!(up_prompt[0]["hooks"][0]["command"].as_str(), Some(cmd));
    }

    // Malformed `.claude/settings.json` fails cleanly without clobbering user content.
    fs::write(&settings_path, "{ not valid json").unwrap();
    let err = install_claude_hooks(&repo, &command).unwrap_err();
    assert_eq!(crate::output::error_code(&err), "invalid_claude_settings");
    assert_eq!(
        fs::read_to_string(&settings_path).unwrap(),
        "{ not valid json"
    );
}

#[test]
fn init_github_actions_workflow_uses_detected_branch_and_scheme() {
    let wf = render_github_actions_workflow("v0.10.0", "My App", "develop");
    assert!(wf.contains("branches: [develop]"), "{wf}");
    assert!(
        wf.contains("permissions:\n  contents: read\n  id-token: write"),
        "{wf}"
    );
    assert!(
        wf.contains("uses: xcloom/xcloom/deploy/github-actions/xcloom@v0.10.0"),
        "{wf}"
    );
    assert!(wf.contains("url: https://cloud.xcloom.dev"), "{wf}");
    assert!(wf.contains("oidc: auto"), "{wf}");
    assert!(wf.contains("scheme: \"My App\""), "{wf}");
    assert!(!wf.contains("curl "), "{wf}");
}

#[test]
fn init_persists_custom_configuration_and_omits_upload_symbols_false() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("custom-cfg-app");
    let xp = repo.join("CustomCfg.xcodeproj");
    let schemes = xp.join("xcshareddata/xcschemes");
    fs::create_dir_all(&schemes).unwrap();
    fs::write(
        xp.join("project.pbxproj"),
        r#"// !$*UTF8*$!
{
  archiveVersion = 1;
  objects = {
    111111111111111111111111 = {
      isa = PBXProject;
      buildConfigurationList = 222222222222222222222222;
      targets = (333333333333333333333333);
    };
    222222222222222222222222 = {
      isa = XCConfigurationList;
      buildConfigurations = (444444444444444444444444);
      defaultConfigurationName = Staging;
    };
    333333333333333333333333 = {
      isa = PBXNativeTarget;
      name = CustomCfg;
      productType = "com.apple.product-type.application";
      buildConfigurationList = 222222222222222222222222;
    };
    444444444444444444444444 = {
      isa = XCBuildConfiguration;
      name = Staging;
      buildSettings = {
        PRODUCT_BUNDLE_IDENTIFIER = "com.example.customcfg";
        SDKROOT = iphoneos;
      };
    };
  };
  rootObject = 111111111111111111111111;
}
"#,
    )
    .unwrap();
    fs::write(
            schemes.join("CustomCfg.xcscheme"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion="1600" version="1.7">
  <BuildAction><BuildActionEntries>
    <BuildActionEntry buildForRunning="YES">
      <BuildableReference BuildableName="CustomCfg.app" BlueprintName="CustomCfg" ReferencedContainer="container:CustomCfg.xcodeproj"/>
    </BuildActionEntry>
  </BuildActionEntries></BuildAction>
  <TestAction buildConfiguration="StagingTest"/>
  <LaunchAction buildConfiguration="Staging"/>
  <ArchiveAction buildConfiguration="StagingRelease"/>
</Scheme>
"#,
        )
        .unwrap();

    let opts = InitOptions {
        github_actions: false,
        force: false,
        lsp: false,
        merge_drivers: false,
        scheme: None,
        no_generate: true,
        json: true,
    };
    run_init(&repo, &opts).unwrap();
    let cfg_raw = fs::read_to_string(repo.join(".xcloom.json")).unwrap();
    let cfg_json: Value = serde_json::from_str(&cfg_raw).unwrap();
    assert_eq!(
        cfg_json["configuration"]["build"].as_str(),
        Some("Staging"),
        "LaunchAction custom configuration must be persisted: {cfg_raw}"
    );
    assert_eq!(
        cfg_json["configuration"]["test"].as_str(),
        Some("StagingTest"),
        "TestAction custom configuration must be persisted: {cfg_raw}"
    );
    assert_eq!(
        cfg_json["configuration"]["archive"].as_str(),
        Some("StagingRelease"),
        "ArchiveAction custom configuration must be persisted: {cfg_raw}"
    );
    assert_eq!(
        cfg_json["configuration"]["testflight"].as_str(),
        Some("StagingRelease"),
        "ArchiveAction custom configuration must also apply to testflight: {cfg_raw}"
    );
    assert!(
            cfg_json["export"].get("upload_symbols").is_none(),
            "P0-16: init must omit upload_symbols=false so archive/testflight default to true: {cfg_raw}"
        );

    // Parsed repo config + archive symbol default must resolve to upload_symbols=true.
    let mut parsed = xcloom_core::config::XCLoomRepoConfig::load_optional(&repo).unwrap();
    assert!(parsed.is_some());
    crate::build_flow::apply_default_archive_upload_symbols(
        &repo,
        None,
        false,
        "archive",
        false,
        &mut parsed,
    );
    assert!(
        parsed.unwrap().export.upload_symbols,
        "omitted upload_symbols must default to true for archive builds"
    );
}

#[test]
fn detect_repo_mcp_clients_detects_antigravity_codex_and_cursor_via_app_home_and_path() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    let home = dir.path().join("home");
    let apps = dir.path().join("Applications");
    let bin = dir.path().join("bin");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&apps).unwrap();
    fs::create_dir_all(&bin).unwrap();

    let sys_agy = apps.join("Antigravity.app");
    let sys_cursor = apps.join("Cursor.app");

    // None present -> only Claude default.
    let none = detect_repo_mcp_clients_with(
        &repo,
        Some(&home),
        &[sys_agy.as_path()],
        &[sys_cursor.as_path()],
        None,
        None,
    );
    assert_eq!(none, vec![InitMcpClient::Claude], "{none:?}");

    // `/Applications/Antigravity.app` detects Antigravity.
    fs::create_dir_all(&sys_agy).unwrap();
    let via_agy_app = detect_repo_mcp_clients_with(
        &repo,
        Some(&home),
        &[sys_agy.as_path()],
        &[sys_cursor.as_path()],
        None,
        None,
    );
    assert!(
        via_agy_app.contains(&InitMcpClient::Antigravity),
        "{via_agy_app:?}"
    );
    fs::remove_dir_all(&sys_agy).unwrap();

    // `~/.gemini/config` detects Antigravity (2.0 / CLI).
    let home_gemini_cfg = home.join(".gemini/config");
    fs::create_dir_all(&home_gemini_cfg).unwrap();
    let via_agy_cfg = detect_repo_mcp_clients_with(
        &repo,
        Some(&home),
        &[sys_agy.as_path()],
        &[sys_cursor.as_path()],
        None,
        None,
    );
    assert!(
        via_agy_cfg.contains(&InitMcpClient::Antigravity),
        "{via_agy_cfg:?}"
    );
    fs::remove_dir_all(home.join(".gemini")).unwrap();

    // `~/.gemini/antigravity` detects Antigravity (IDE v1).
    fs::create_dir_all(home.join(".gemini/antigravity")).unwrap();
    let via_agy_v1 = detect_repo_mcp_clients_with(
        &repo,
        Some(&home),
        &[sys_agy.as_path()],
        &[sys_cursor.as_path()],
        None,
        None,
    );
    assert!(
        via_agy_v1.contains(&InitMcpClient::Antigravity),
        "{via_agy_v1:?}"
    );
    fs::remove_dir_all(home.join(".gemini")).unwrap();

    // `~/.codex` detects Codex.
    fs::create_dir_all(home.join(".codex")).unwrap();
    let via_codex_home = detect_repo_mcp_clients_with(
        &repo,
        Some(&home),
        &[sys_agy.as_path()],
        &[sys_cursor.as_path()],
        None,
        None,
    );
    assert!(
        via_codex_home.contains(&InitMcpClient::Codex),
        "{via_codex_home:?}"
    );
    fs::remove_dir_all(home.join(".codex")).unwrap();

    // `/Applications/Cursor.app` detects Cursor.
    fs::create_dir_all(&sys_cursor).unwrap();
    let via_app = detect_repo_mcp_clients_with(
        &repo,
        Some(&home),
        &[sys_agy.as_path()],
        &[sys_cursor.as_path()],
        None,
        None,
    );
    assert!(via_app.contains(&InitMcpClient::Cursor), "{via_app:?}");
    fs::remove_dir_all(&sys_cursor).unwrap();

    // `~/.cursor` detects Cursor.
    let home_cursor = home.join(".cursor");
    fs::create_dir_all(&home_cursor).unwrap();
    let via_home = detect_repo_mcp_clients_with(
        &repo,
        Some(&home),
        &[sys_agy.as_path()],
        &[sys_cursor.as_path()],
        None,
        None,
    );
    assert!(via_home.contains(&InitMcpClient::Cursor), "{via_home:?}");
    fs::remove_dir_all(&home_cursor).unwrap();

    // `<repo>/opencode.json` detects OpenCode.
    fs::write(repo.join("opencode.json"), "{}\n").unwrap();
    let via_oc_file = detect_repo_mcp_clients_with(
        &repo,
        Some(&home),
        &[sys_agy.as_path()],
        &[sys_cursor.as_path()],
        None,
        None,
    );
    assert!(
        via_oc_file.contains(&InitMcpClient::OpenCode),
        "{via_oc_file:?}"
    );
    fs::remove_file(repo.join("opencode.json")).unwrap();

    // `<repo>/.opencode` detects OpenCode.
    fs::create_dir_all(repo.join(".opencode")).unwrap();
    let via_oc_dir = detect_repo_mcp_clients_with(
        &repo,
        Some(&home),
        &[sys_agy.as_path()],
        &[sys_cursor.as_path()],
        None,
        None,
    );
    assert!(
        via_oc_dir.contains(&InitMcpClient::OpenCode),
        "{via_oc_dir:?}"
    );
    fs::remove_dir_all(repo.join(".opencode")).unwrap();

    // `~/.config/opencode` detects OpenCode.
    let home_opencode = home.join(".config/opencode");
    fs::create_dir_all(&home_opencode).unwrap();
    let via_oc_home = detect_repo_mcp_clients_with(
        &repo,
        Some(&home),
        &[sys_agy.as_path()],
        &[sys_cursor.as_path()],
        None,
        None,
    );
    assert!(
        via_oc_home.contains(&InitMcpClient::OpenCode),
        "{via_oc_home:?}"
    );
    fs::remove_dir_all(home.join(".config")).unwrap();

    // `agy`, `codex`, `cursor`, and `opencode` executables on PATH detect all four in priority order.
    for tool in ["agy", "codex", "cursor", "opencode"] {
        let tool_bin = bin.join(tool);
        fs::write(&tool_bin, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&tool_bin).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&tool_bin, perms).unwrap();
        }
    }
    let via_path = detect_repo_mcp_clients_with(
        &repo,
        Some(&home),
        &[sys_agy.as_path()],
        &[sys_cursor.as_path()],
        None,
        Some(bin.as_os_str()),
    );
    assert_eq!(
        via_path,
        vec![
            InitMcpClient::Claude,
            InitMcpClient::Codex,
            InitMcpClient::Antigravity,
            InitMcpClient::Cursor,
            InitMcpClient::OpenCode,
        ],
        "{via_path:?}"
    );
}
