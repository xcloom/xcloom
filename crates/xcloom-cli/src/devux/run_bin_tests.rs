use super::*;

#[test]
fn a_regular_file_product_is_a_bare_executable_and_a_bundle_directory_is_an_app() {
    // Before the fix `xcloom run --device macos` read `<product>/Contents/Info.plist` for every
    // product and failed with `Not a directory (os error 20)` on a SwiftPM executable.
    let td = tempfile::tempdir().unwrap();
    let exe = td.path().join("Products/Debug/Hello");
    std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
    std::fs::write(&exe, b"\xcf\xfa\xed\xfe").unwrap();
    assert_eq!(classify_run_product(&exe), RunProduct::BareExecutable);

    let app = td.path().join("Products/Debug/Mac.app");
    std::fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
    assert_eq!(classify_run_product(&app), RunProduct::AppBundle);

    // A missing product stays on the bundle path, which reports the missing Info.plist.
    assert_eq!(
        classify_run_product(&td.path().join("Products/Debug/Gone")),
        RunProduct::AppBundle
    );
}

#[test]
fn exit_code_is_the_programs_own_or_128_plus_the_signal() {
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(exit_code_of(ExitStatus::from_raw(0)), 0);
    assert_eq!(exit_code_of(ExitStatus::from_raw(3 << 8)), 3);
    // SIGTERM (15) and SIGINT (2), as a shell reports them.
    assert_eq!(exit_code_of(ExitStatus::from_raw(15)), 143);
    assert_eq!(exit_code_of(ExitStatus::from_raw(2)), 130);
}

#[test]
fn a_bare_executable_for_another_device_is_a_usage_error_naming_the_working_command() {
    let exe = Path::new("/dd/Products/Debug/Hello");
    for platform in [ApplePlatform::IosSimulator, ApplePlatform::Ios] {
        let err = check_bare_executable_platform(platform, exe, " --repo 'my tools'").unwrap_err();
        assert_eq!(
            crate::output::error_code(&err),
            "usage_error",
            "{platform:?}"
        );
        assert_eq!(crate::output::error_exit_code(&err), 2);
        let msg = format!("{err:#}");
        assert!(
            msg.contains("/dd/Products/Debug/Hello is a command-line executable")
                && msg.ends_with("xcloom run --device macos --repo 'my tools'"),
            "{msg}"
        );
    }
    if cfg!(target_os = "macos") {
        assert!(check_bare_executable_platform(ApplePlatform::MacOs, exe, "").is_ok());
    }
}

#[test]
fn repo_flag_is_empty_for_the_current_directory_and_quoted_otherwise() {
    assert_eq!(repo_flag(Path::new(".")), "");
    assert_eq!(repo_flag(Path::new("tools/hello")), " --repo tools/hello");
    assert_eq!(repo_flag(Path::new("my tools")), " --repo 'my tools'");
}

#[test]
fn json_result_carries_exit_code_and_captured_output() {
    let build = serde_json::json!({"engine": "direct"});
    let doc = bare_run_json(
        &build,
        Path::new("/dd/Hello"),
        3,
        b"Hello, world!\n",
        b"warn\n",
    );
    assert_eq!(doc["ok"], false);
    assert_eq!(doc["exit_code"], 3);
    assert_eq!(doc["product"], "executable");
    assert_eq!(doc["device"], "macos");
    assert_eq!(doc["engine"], "direct");
    assert_eq!(doc["app_path"], "/dd/Hello");
    assert_eq!(doc["stdout"], "Hello, world!\n");
    assert_eq!(doc["stderr"], "warn\n");
    assert_eq!(
        bare_run_json(&build, Path::new("/x"), 0, b"", b"")["ok"],
        true
    );
}
