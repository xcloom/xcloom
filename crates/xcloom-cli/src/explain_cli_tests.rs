use super::*;

#[test]
fn explain_fix_is_dry_run_and_apply_patches_user_script_sandboxing_with_backup() {
    let td = tempfile::tempdir().unwrap();
    let proj = td.path().join("Demo.xcodeproj");
    fs::create_dir_all(&proj).unwrap();
    let pbx = proj.join("project.pbxproj");
    fs::write(
        &pbx,
        "buildSettings = {\n\tENABLE_USER_SCRIPT_SANDBOXING = YES;\n};\n",
    )
    .unwrap();

    let err_log = "error: Sandbox: bash(1234) deny(1) file-write-create /tmp/out.txt\n";
    let plan_json: Value = serde_json::from_str(
        &run_mcp_explain(&json!({
            "text": err_log,
            "repo_dir": td.path().to_string_lossy(),
            "fix": true,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(plan_json["matched"], json!(true));
    assert!(plan_json["footer"]
        .as_str()
        .unwrap_or("")
        .starts_with("Hint:"));
    assert_eq!(plan_json["fix_reports"][0]["applied"], json!(false));
    assert!(fs::read_to_string(&pbx)
        .unwrap()
        .contains("ENABLE_USER_SCRIPT_SANDBOXING = YES"));

    // Apply mutates project.pbxproj with backup.
    let apply_json: Value = serde_json::from_str(
        &run_mcp_explain(&json!({
            "text": err_log,
            "repo_dir": td.path().to_string_lossy(),
            "apply": true,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(apply_json["fix_reports"][0]["applied"], json!(true));
    assert!(apply_json["fix_reports"][0]["backup_path"]
        .as_str()
        .is_some());
    assert!(fs::read_to_string(&pbx)
        .unwrap()
        .contains("ENABLE_USER_SCRIPT_SANDBOXING = NO"));
}

#[test]
fn explain_fix_dry_run_never_deletes_module_cache_until_apply() {
    let td = tempfile::tempdir().unwrap();
    fs::write(
        td.path().join("Package.swift"),
        "// swift-tools-version: 5.9\n",
    )
    .unwrap();
    let mod_cache = td.path().join("DerivedData/ModuleCache.noindex");
    fs::create_dir_all(&mod_cache).unwrap();
    fs::write(mod_cache.join("A.pcm"), b"stale").unwrap();

    let err_log = "fatal error: module file 'Foo.pcm' is out of date and needs to be rebuilt\n";
    let plan_json: Value = serde_json::from_str(
        &run_mcp_explain(&json!({
            "text": err_log,
            "repo_dir": td.path().to_string_lossy(),
            "fix": true,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(plan_json["fix_reports"][0]["applied"], json!(false));
    assert!(
        mod_cache.exists(),
        "--fix dry-run must never delete directories"
    );

    let apply_json: Value = serde_json::from_str(
        &run_mcp_explain(&json!({
            "text": err_log,
            "repo_dir": td.path().to_string_lossy(),
            "apply": true,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(apply_json["fix_reports"][0]["applied"], json!(true));
    assert!(
        !mod_cache.exists(),
        "--apply must clear confined ModuleCache.noindex"
    );
}

#[test]
fn explain_apply_refuses_directory_without_project_marker() {
    let td = tempfile::tempdir().unwrap();
    let fake_global_dd = td.path().join("DerivedData/App-123");
    fs::create_dir_all(&fake_global_dd).unwrap();
    fs::write(fake_global_dd.join("build.db"), b"keep").unwrap();

    let err_log =
        "error: module compiled with Swift 5.9 cannot be imported by the Swift 6.0 compiler\n";
    let err = run_mcp_explain(&json!({
        "text": err_log,
        "repo_dir": td.path().to_string_lossy(),
        "apply": true,
    }))
    .expect_err("must refuse apply when repo_dir lacks any project marker");
    assert!(
        format!("{err:#}").contains("project marker"),
        "unexpected error: {err:#}"
    );
    assert!(
        fake_global_dd.exists(),
        "DerivedData must remain untouched when project marker validation fails"
    );
}

#[test]
fn explain_apply_defaults_to_top_diagnosis_only_and_supports_explicit_fix_id() {
    let td = tempfile::tempdir().unwrap();
    let proj = td.path().join("Demo.xcodeproj");
    fs::create_dir_all(&proj).unwrap();
    let pbx = proj.join("project.pbxproj");
    fs::write(
        &pbx,
        "buildSettings = {\n\tENABLE_USER_SCRIPT_SANDBOXING = YES;\n};\n",
    )
    .unwrap();
    let mod_cache = td.path().join("DerivedData/ModuleCache.noindex");
    fs::create_dir_all(&mod_cache).unwrap();
    fs::write(mod_cache.join("A.pcm"), b"stale").unwrap();

    // Two diagnoses in one log: higher-priority top diagnosis + lower-priority secondary diagnosis.
    let combined = concat!(
        "error: Sandbox: bash(1234) deny(1) file-write-create /tmp/out.txt\n",
        "fatal error: module file 'Foo.pcm' is out of date and needs to be rebuilt\n",
    );
    let report = explain_error_text(combined, Some(td.path()));
    assert!(
        report.diagnoses.len() >= 2,
        "expected >=2 matched diagnoses: {:?}",
        report.diagnoses
    );
    let top_id = report.diagnoses[0].id.clone();
    let second_id = report.diagnoses[1].id.clone();

    // Default `--apply` without `--fix-id` must ONLY execute the single top diagnosis.
    let apply_top: Value = serde_json::from_str(
        &run_mcp_explain(&json!({
            "text": combined,
            "repo_dir": td.path().to_string_lossy(),
            "apply": true,
        }))
        .unwrap(),
    )
    .unwrap();
    let applied_list = apply_top["fix_reports"].as_array().unwrap();
    assert_eq!(
        applied_list.len(),
        1,
        "default --apply must apply at most 1 (top) diagnosis, got: {applied_list:?}"
    );

    // Explicit `fix_id` selects the secondary diagnosis cleanly.
    let apply_second: Value = serde_json::from_str(
        &run_mcp_explain(&json!({
            "text": combined,
            "repo_dir": td.path().to_string_lossy(),
            "apply": true,
            "fix_id": second_id,
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(apply_second["fix_reports"].as_array().unwrap().len(), 1);
    assert_ne!(top_id, second_id);

    // Unknown `fix_id` fails cleanly.
    let bad = run_mcp_explain(&json!({
        "text": combined,
        "repo_dir": td.path().to_string_lossy(),
        "apply": true,
        "fix_id": "nonexistent_diag_id",
    }));
    assert!(bad.is_err());
}

#[test]
fn explain_bounded_reader_rejects_oversized_inputs() {
    let oversized = vec![b'x'; (MAX_EXPLAIN_INPUT_BYTES as usize) + 16];
    let err = read_bounded_reader(oversized.as_slice(), "test-log", MAX_EXPLAIN_INPUT_BYTES)
        .expect_err("oversized log must be rejected");
    assert!(
        format!("{err:#}").contains("4 MiB"),
        "unexpected oversized error: {err:#}"
    );

    let td = tempfile::tempdir().unwrap();
    let big_file = td.path().join("giant.log");
    fs::write(&big_file, &oversized).unwrap();
    assert!(read_bounded_file(&big_file).is_err());
}

#[test]
fn format_error_footer_returns_none_for_clean_or_unknown_text() {
    assert!(format_error_footer("ordinary unrelated message").is_none());
    let hint =
        format_error_footer("error: Sandbox: rsync(999) deny(1) file-read-data /work/file.txt");
    assert!(hint.as_deref().is_some_and(|s| s.starts_with("Hint:")));
}

#[test]
fn explain_input_rejects_empty_stdin_missing_log_file_and_directory_with_typed_codes() {
    // Empty non-TTY stdin without args (CI/agent invocation) must fail cleanly, not exit 0.
    let empty_pipe = load_explain_input_from(
        None,
        false,
        || StdinState::Ready,
        || Ok("  \n\t ".to_string()),
    )
    .unwrap_err();
    assert_eq!(crate::output::error_code(&empty_pipe), "missing_input");
    assert!(empty_pipe.to_string().contains("xcloom explain"));

    // Explicit --stdin with empty payload also returns missing_input.
    let empty_forced =
        load_explain_input_from(None, true, || StdinState::Tty, || Ok(String::new())).unwrap_err();
    assert_eq!(crate::output::error_code(&empty_forced), "missing_input");

    // Missing file path lookalikes must not silently match 0 diagnostic patterns.
    let td = tempfile::tempdir().unwrap();
    let missing_abs = td.path().join("definitely-missing-xcodebuild.log");
    let missing_err = load_explain_input_from(
        Some(missing_abs.to_str().unwrap()),
        false,
        || unreachable!(),
        || unreachable!(),
    )
    .unwrap_err();
    assert_eq!(
        crate::output::error_code(&missing_err),
        "input_file_not_found"
    );
    assert!(missing_err.to_string().contains("does not exist"));

    let missing_rel = load_explain_input_from(
        Some("nonexistent-build.log"),
        false,
        || unreachable!(),
        || unreachable!(),
    )
    .unwrap_err();
    assert_eq!(
        crate::output::error_code(&missing_rel),
        "input_file_not_found"
    );

    // Passing a directory reports invalid_input.
    let dir_err = load_explain_input_from(
        Some(td.path().to_str().unwrap()),
        false,
        || unreachable!(),
        || unreachable!(),
    )
    .unwrap_err();
    assert_eq!(crate::output::error_code(&dir_err), "invalid_input");

    // Inline compiler error containing a nonexistent file path still parses as raw text.
    let inline = "error: Sandbox: bash(1234) deny(1) file-write-create /tmp/nope.txt";
    assert_eq!(
        load_explain_input_from(Some(inline), false, || unreachable!(), || unreachable!()).unwrap(),
        inline
    );

    // No argument on a terminal, or on a pipe that stays silent: a usage error (exit 2)
    // with the usage line, and stdin is never read.
    for state in [StdinState::Tty, StdinState::Idle] {
        let err = load_explain_input_from(None, false, || state, || unreachable!()).unwrap_err();
        assert_eq!(crate::output::error_code(&err), "usage_error", "{state:?}");
        assert_eq!(
            crate::output::error_exit_code(&err),
            crate::output::EXIT_USAGE
        );
        assert!(err.to_string().contains("usage: xcloom explain"), "{err}");
    }
    // A pipe with data is read as before; `--stdin` never probes, so a slow producer is fine.
    assert_eq!(
        load_explain_input_from(None, false, || StdinState::Ready, || Ok("error: x".into()))
            .unwrap(),
        "error: x"
    );
    assert_eq!(
        load_explain_input_from(None, true, || unreachable!(), || Ok("error: y".into())).unwrap(),
        "error: y"
    );

    // `validate_explain_project_root` returns typed `missing_project_marker` with remediation.
    let marker_err = validate_explain_project_root(td.path()).unwrap_err();
    assert_eq!(
        crate::output::error_code(&marker_err),
        "missing_project_marker"
    );
    assert!(marker_err.to_string().contains("project marker"));
    assert!(marker_err.to_string().contains("--repo"));
}
