use super::*;
use xcloom_test_support::PlistWriteNoSyncExt;

#[test]
fn developer_dir_pointing_at_command_line_tools_is_an_error_with_the_fix() {
    let td = tempfile::tempdir().unwrap();
    let clt = td.path().join("CommandLineTools");
    fs::create_dir_all(clt.join("usr/bin")).unwrap();
    fs::write(clt.join("usr/bin/swiftc"), b"").unwrap();

    let err = validate_explicit_developer_dir(Some(&clt))
        .expect("a CLT-only DEVELOPER_DIR must be reported");
    assert!(err.contains("Command Line Tools"), "{err}");
    assert!(err.contains("unset DEVELOPER_DIR"), "{err}");
    assert!(
        err.contains("sudo xcode-select -s /Applications/Xcode.app/Contents/Developer"),
        "{err}"
    );

    let report = json!({
        "os": "macos",
        "developer_dir_error": err,
        "resolved_release_xcode": {
            "version": "0.0",
            "build_version": "",
            "channel": "Release",
            "is_clt_only": true,
        }
    });
    let health = evaluate_doctor_health(&report, false);
    assert!(health.failures.iter().any(|f| f.check == "developer_dir"));
    let xcode = crate::doctor_render::xcode_check(&report);
    assert_eq!(xcode.mark, crate::doctor_render::Mark::Fail);
    assert!(
        !xcode
            .details
            .iter()
            .any(|d| d.starts_with("release builds")),
        "CLT-only DEVELOPER_DIR must not report a Release Xcode: {xcode:?}"
    );
}

#[test]
fn xcode_select_on_command_line_tools_is_a_warning() {
    let warn = xcode_select_clt_warning(Path::new(COMMAND_LINE_TOOLS_DIR))
        .expect("xcode-select on the CLT must warn");
    assert!(warn.contains("sudo xcode-select -s"), "{warn}");
    assert!(!warn.contains("unset DEVELOPER_DIR"), "{warn}");
    let td = tempfile::tempdir().unwrap();
    assert!(xcode_select_clt_warning(td.path()).is_none());

    let report = json!({ "os": "macos", "xcode_select_warning": warn });
    let health = evaluate_doctor_health(&report, false);
    assert!(health.warnings.iter().any(|f| f.check == "xcode_select"));
}

#[test]
fn host_tool_probe_reports_missing_tools_with_remediation_on_empty_path() {
    let mac_missing = probe_host_tools_in("macos", "");
    let names: Vec<&str> = mac_missing.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, vec!["git", "xcrun", "xcodebuild", "codesign"]);
    for t in &mac_missing {
        assert!(
            !t.available,
            "tool {} must be missing on empty PATH",
            t.name
        );
        assert!(t.path.is_none());
        assert!(
            t.remediation
                .as_deref()
                .is_some_and(|r| !r.trim().is_empty()),
            "missing tool {} must carry remediation hint",
            t.name
        );
    }

    let linux_missing = probe_host_tools_in("linux", "");
    assert_eq!(linux_missing.len(), 1);
    assert_eq!(linux_missing[0].name, "git");
    assert!(!linux_missing[0].available);
    assert!(linux_missing[0]
        .remediation
        .as_deref()
        .is_some_and(|r| r.contains("git")));
}

#[cfg(unix)]
#[test]
fn host_tool_probe_finds_executable_tools_and_doctor_json_exposes_host_tools() {
    use std::os::unix::fs::PermissionsExt;

    let td = tempfile::tempdir().unwrap();
    let bin = td.path().join("bin");
    fs::create_dir_all(&bin).unwrap();
    for tool in ["git", "xcrun", "xcodebuild", "codesign"] {
        let p = bin.join(tool);
        fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let found = probe_host_tools_in("macos", bin.to_str().unwrap());
    assert!(found.iter().all(|t| t.available && t.remediation.is_none()));
    assert!(found
        .iter()
        .all(|t| t.path.as_deref().is_some_and(|p| p.contains("/bin/"))));

    use crate::doctor_render::{host_tools_check, Mark};
    let ok = host_tools_check(&serde_json::to_value(&found).unwrap(), false).unwrap();
    assert_eq!(ok.mark, Mark::Ok);
    assert_eq!(ok.summary, "git, xcrun, xcodebuild, codesign");

    let missing = probe_host_tools_in("macos", "");
    let miss = host_tools_check(&serde_json::to_value(&missing).unwrap(), false).unwrap();
    assert_eq!(miss.mark, Mark::Fail);
    assert_eq!(miss.summary, "missing git, xcrun, xcodebuild, codesign");
    assert_eq!(miss.details.len(), 4, "one detail per tool: {miss:?}");
    // With Xcode missing, xcodebuild and xcrun are explained by it; git and codesign are not.
    let blocked = host_tools_check(&serde_json::to_value(&missing).unwrap(), true).unwrap();
    assert_eq!(blocked.mark, Mark::Fail);
}

#[test]
fn doctor_report_and_human_output_surface_metal_toolchain_status_and_hint() {
    let td = tempfile::tempdir().unwrap();
    let apps = td.path().join("Applications");
    let app = apps.join("Xcode.app/Contents");
    let dev = app.join("Developer");
    fs::create_dir_all(dev.join("Platforms")).unwrap();
    let mut ver = plist::Dictionary::new();
    ver.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String("27.1".into()),
    );
    ver.insert(
        "ProductBuildVersion".into(),
        plist::Value::String("27B100".into()),
    );
    plist::Value::Dictionary(ver)
        .write_xml_nosync(app.join("version.plist"))
        .unwrap();

    let missing_rep = collect_doctor_report(None, Some(&apps), None, None, None);
    assert_eq!(missing_rep["metal_toolchain_installed"], json!(false));
    assert_eq!(
        missing_rep["metal_toolchain_remediation"],
        json!("xcodebuild -downloadComponent MetalToolchain")
    );
    use crate::doctor_render::{metal_check, root_causes, Mark};
    assert_eq!(metal_check(&missing_rep, false).mark, Mark::Warn);
    // The missing Metal toolchain is a root cause on a macOS host only; the report records the
    // host it ran on, so pin it instead of inheriting the test machine's.
    let on_host = |os: &str| {
        let mut rep = missing_rep.clone();
        rep["os"] = json!(os);
        root_causes(&evaluate_doctor_health(&rep, false))
    };
    let causes = on_host("macos");
    assert!(
        causes.iter().any(|c| c.id == "metal_toolchain"
            && c.fix.as_deref() == Some("xcodebuild -downloadComponent MetalToolchain")),
        "{causes:?}"
    );
    let linux = on_host("linux");
    assert!(
        !linux.iter().any(|c| c.id == "metal_toolchain"),
        "{linux:?}"
    );

    let metal_bin = dev.join("Toolchains/Metal.xctoolchain/usr/bin/metal");
    fs::create_dir_all(metal_bin.parent().unwrap()).unwrap();
    fs::write(&metal_bin, b"metal").unwrap();
    let ok_rep = collect_doctor_report(None, Some(&apps), None, None, None);
    assert_eq!(ok_rep["metal_toolchain_installed"], json!(true));
    assert!(ok_rep["metal_toolchain_remediation"].is_null());
    assert_eq!(metal_check(&ok_rep, false).mark, Mark::Ok);
}

#[test]
fn doctor_fails_when_macos_xcode_has_zero_simulator_runtimes_and_verifies_xcrun_tools() {
    // 1. Runtime JSON counter distinguishes available iOS vs unavailable/non-iOS runtimes.
    assert_eq!(
        count_available_ios_simulator_runtimes_json(r#"{"runtimes":[]}"#),
        Some(0)
    );
    assert_eq!(
        count_available_ios_simulator_runtimes_json(
            r#"{"runtimes":[
                {"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-26-0","platform":"iOS","isAvailable":false},
                {"identifier":"com.apple.CoreSimulator.SimRuntime.tvOS-26-0","platform":"tvOS","isAvailable":true}
            ]}"#
        ),
        Some(0)
    );
    assert_eq!(
        count_available_ios_simulator_runtimes_json(
            r#"{"runtimes":[
                {"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-26-0","platform":"iOS","isAvailable":true},
                {"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-27-0","platform":"iOS","isAvailable":true}
            ]}"#
        ),
        Some(2)
    );

    // 2. macOS report with Xcode installed + 0 iOS Simulator runtimes fails doctor health.
    let rep = json!({
        "os": "macos",
        "xcode_build": "27B100",
        "ios_simulator_runtimes_count": 0,
        "host_tools": [],
        "toolchain_compilers": [],
    });
    let health = evaluate_doctor_health(&rep, false);
    assert_eq!(health.status, "fail");
    assert!(
        health
            .failures
            .iter()
            .any(|f| f.check == "ios_simulator_runtimes"
                && f.remediation
                    .as_deref()
                    .is_some_and(|r| r.contains("xcodebuild -downloadPlatform iOS"))),
        "{health:?}"
    );

    // 3. `xcrun --find` verification catches CLT-only `/usr/bin/xcodebuild` shim and missing `actool`/`simctl`.
    let mut host_tools = vec![HostToolStatus {
        name: "xcodebuild".into(),
        available: true,
        path: Some("/usr/bin/xcodebuild".into()),
        required_for: "fallback builds".into(),
        remediation: None,
    }];
    let mut compilers = probe_macos_compilers_in("", "");
    verify_macos_tools_with_xcrun_using(&mut host_tools, &mut compilers, |tool| match tool {
        "swiftc" => Some(PathBuf::from(
            "/Library/Developer/CommandLineTools/usr/bin/swiftc",
        )),
        "clang" => Some(PathBuf::from(
            "/Library/Developer/CommandLineTools/usr/bin/clang",
        )),
        _ => None,
    });
    assert!(
        !host_tools[0].available,
        "CLT shim xcodebuild must fail xcrun verification"
    );
    assert!(compilers.iter().any(|c| c.name == "swiftc" && c.available));
    assert!(compilers.iter().any(|c| c.name == "clang" && c.available));
    assert!(compilers.iter().any(|c| c.name == "actool" && !c.available));
    assert!(compilers.iter().any(|c| c.name == "simctl" && !c.available));

    // 4. Linux remote cluster message never claims local macOS Xcode `--local` builds are ready.
    use crate::doctor_render::remote_builds_check;
    let linux_line = remote_builds_check("linux", false, "", false, false).summary;
    assert!(
        !linux_line.contains("--local") && !linux_line.contains("local builds"),
        "{linux_line}"
    );
    assert!(linux_line.contains("xcloom login"), "{linux_line}");
    #[cfg(not(feature = "linux-cross"))]
    {
        assert!(
            !linux_line.contains("setup-script") && !linux_line.contains("linux-build"),
            "OSS Linux doctor hint must not suggest unavailable cross-build commands: {linux_line}"
        );
        assert!(
            linux_line.contains("car") && linux_line.contains("cache"),
            "OSS Linux doctor hint should name available non-Apple-SDK tools: {linux_line}"
        );
    }
    let linux_cross_line = remote_builds_check("linux", false, "", false, true).summary;
    assert!(
        linux_cross_line.contains("xcloom linux-build"),
        "{linux_cross_line}"
    );
    let mac_line = remote_builds_check("macos", false, "", false, false).summary;
    assert!(mac_line.contains("local builds only"), "{mac_line}");
}
