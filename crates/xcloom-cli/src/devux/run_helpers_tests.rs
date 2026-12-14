use super::*;
use std::fs;

#[test]
fn physical_udid_and_devicectl_routing_distinguish_physical_from_simulator() {
    assert!(looks_like_physical_apple_udid("00008130-001234567890001E"));
    assert!(looks_like_physical_apple_udid(
        "0123456789abcdef0123456789abcdef01234567"
    ));
    assert!(!looks_like_physical_apple_udid(
        "11111111-2222-3333-4444-555555555555"
    ));

    assert_eq!(
        classify_run_device_target("00008130-001234567890001E", None),
        RunDeviceTarget::Physical {
            selector: "00008130-001234567890001E".into()
        }
    );
    assert_eq!(
        classify_run_device_target("11111111-2222-3333-4444-555555555555", None),
        RunDeviceTarget::Simulator {
            query: "11111111-2222-3333-4444-555555555555".into()
        }
    );

    let attached = vec![PhysicalDevice {
        name: "Dev iPhone".into(),
        udid: "00008130-001234567890001E".into(),
        coredevice_id: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE".into(),
        os_version: "27.1".into(),
        model: "iPhone17,1".into(),
        pairing_state: "paired".into(),
        transport: "wired".into(),
    }];
    assert_eq!(
        classify_run_device_target("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", Some(&attached)),
        RunDeviceTarget::Physical {
            selector: "00008130-001234567890001E".into()
        }
    );
    assert_eq!(
        classify_run_device_target("Dev iPhone", Some(&attached)),
        RunDeviceTarget::Physical {
            selector: "00008130-001234567890001E".into()
        }
    );
    assert_eq!(
        classify_run_device_target("macos", Some(&attached)),
        RunDeviceTarget::MacOs
    );
    assert_eq!(
        classify_run_device_target("physical", Some(&attached)),
        RunDeviceTarget::Physical {
            selector: "auto".into()
        }
    );
}

#[test]
fn cli_configuration_precedence_honors_cli_repo_and_xcscheme() {
    let td = tempfile::tempdir().unwrap();
    let xp = td.path().join("Demo.xcodeproj");
    fs::create_dir_all(xp.join("xcshareddata/xcschemes")).unwrap();
    fs::write(
            xp.join("xcshareddata/xcschemes/Demo.xcscheme"),
            r#"<Scheme><TestAction buildConfiguration="StagingTest"/><LaunchAction buildConfiguration="StagingRun"/></Scheme>"#,
        )
        .unwrap();

    // 1. Empty `.xcloom.json` configuration falls through to `.xcscheme` (`TestAction` vs `LaunchAction`).
    let empty_cfg = XCLoomRepoConfig::default();
    assert_eq!(
        resolve_cli_configuration("", Some(&empty_cfg), Some(&xp), Some("Demo"), "test", None)
            .as_deref(),
        Some("StagingTest")
    );
    assert_eq!(
        resolve_cli_configuration("", Some(&empty_cfg), Some(&xp), Some("Demo"), "build", None)
            .as_deref(),
        Some("StagingRun")
    );

    // 2. Explicit `.xcloom.json` configuration overrides `.xcscheme`.
    let repo_cfg = XCLoomRepoConfig {
        configuration: ConfigurationSpec::Single("CustomRepo".into()),
        ..Default::default()
    };
    assert_eq!(
        resolve_cli_configuration("", Some(&repo_cfg), Some(&xp), Some("Demo"), "test", None)
            .as_deref(),
        Some("CustomRepo")
    );

    // 3. Explicit CLI `--configuration` overrides both `.xcloom.json` and `.xcscheme`.
    assert_eq!(
        resolve_cli_configuration(
            "CliOverride",
            Some(&repo_cfg),
            Some(&xp),
            Some("Demo"),
            "test",
            None
        )
        .as_deref(),
        Some("CliOverride")
    );
}

#[cfg(unix)]
#[test]
fn cli_configuration_honors_trusted_monorepo_confine_root() {
    use std::os::unix::fs::symlink;

    let td = tempfile::tempdir().unwrap();
    let monorepo = td.path().join("monorepo");
    let outside = td.path().join("outside");
    let repo_real = monorepo.join("apps/ios");
    let proj = repo_real.join("App.xcodeproj");
    let shared = monorepo.join("shared/xcshareddata");
    let out_shared = outside.join("shared/xcshareddata");

    fs::create_dir_all(monorepo.join(".git")).unwrap();
    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(shared.join("xcschemes")).unwrap();
    fs::create_dir_all(out_shared.join("xcschemes")).unwrap();
    fs::write(proj.join("project.pbxproj"), "// !$*UTF8*$!\n{}\n").unwrap();
    let scheme_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme version = "1.7">
   <TestAction buildConfiguration = "CustomTest"/>
   <LaunchAction buildConfiguration = "CustomRun"/>
</Scheme>"#;
    fs::write(shared.join("xcschemes/App.xcscheme"), scheme_xml).unwrap();
    fs::write(out_shared.join("xcschemes/App.xcscheme"), scheme_xml).unwrap();

    // Symlink points outside `repo_real` (`monorepo/apps/ios`) but inside `monorepo/`.
    symlink("../../../shared/xcshareddata", proj.join("xcshareddata")).unwrap();

    let monorepo_canon = fs::canonicalize(&monorepo).unwrap();
    let repo_canon = fs::canonicalize(&repo_real).unwrap();

    // 1. Enclosing `.git` widens trusted confinement root to `monorepo/`.
    let confine_root = resolve_cli_confine_root(&repo_real, Some(&proj), None, false);
    assert_eq!(confine_root, monorepo_canon);
    assert_eq!(
        resolve_cli_configuration(
            "",
            None,
            Some(&proj),
            Some("App"),
            "test",
            Some(&confine_root)
        )
        .as_deref(),
        Some("CustomTest")
    );
    assert_eq!(
        resolve_cli_configuration(
            "",
            None,
            Some(&proj),
            Some("App"),
            "build",
            Some(&confine_root)
        )
        .as_deref(),
        Some("CustomRun")
    );

    // Narrower `Some(&repo_real)` misses the sibling-dir scheme and falls back to `None`.
    assert_eq!(
        resolve_cli_configuration("", None, Some(&proj), Some("App"), "test", Some(&repo_real)),
        None
    );

    // 2. `untrusted_pr = true` stays pinned to `repo_real` and rejects the ancestor symlink.
    let untrusted_root = resolve_cli_confine_root(&repo_real, Some(&proj), None, true);
    assert_eq!(untrusted_root, repo_canon);
    assert_eq!(
        resolve_cli_configuration(
            "",
            None,
            Some(&proj),
            Some("App"),
            "test",
            Some(&untrusted_root)
        ),
        None
    );

    // 3. Explicit `workspace_root` in `.xcloom.json` works without `.git`.
    fs::remove_dir_all(monorepo.join(".git")).unwrap();
    let ws_cfg = XCLoomRepoConfig {
        workspace_root: "../..".into(),
        ..Default::default()
    };
    let ws_confine = resolve_cli_confine_root(&repo_real, Some(&proj), Some(&ws_cfg), false);
    assert_eq!(ws_confine, monorepo_canon);
    assert_eq!(
        resolve_cli_configuration(
            "",
            Some(&ws_cfg),
            Some(&proj),
            Some("App"),
            "test",
            Some(&ws_confine)
        )
        .as_deref(),
        Some("CustomTest")
    );

    // 4. Out-of-monorepo symlink is still refused even in trusted mode.
    fs::remove_file(proj.join("xcshareddata")).unwrap();
    symlink(&out_shared, proj.join("xcshareddata")).unwrap();
    assert_eq!(
        resolve_cli_configuration(
            "",
            Some(&ws_cfg),
            Some(&proj),
            Some("App"),
            "test",
            Some(&ws_confine)
        ),
        None
    );
}
