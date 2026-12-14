use super::*;
use crate::devux::tests::{
    make_device_signed_app, make_valid_appstore_app, resign_device_app, sign_appstore_app_dir,
};
use proptest::prelude::*;
use serde_json::json;

#[cfg(unix)]
#[test]
fn launchctl_load_failure_is_reported_not_printed_as_installed() {
    use std::os::unix::process::ExitStatusExt;
    let plist = Path::new("/tmp/example.plist");
    let out = |code: i32, stderr: &str| {
        Ok(std::process::Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: Vec::new(),
            stderr: stderr.as_bytes().to_vec(),
        })
    };
    assert!(check_launchctl_load(out(0, ""), plist).is_ok());
    let err =
        check_launchctl_load(out(0, "Load failed: 5: Input/output error\n"), plist).unwrap_err();
    assert!(err.to_string().contains("Load failed"), "{err}");
    assert!(check_launchctl_load(out(1, ""), plist).is_err());
    let spawn_err = std::io::Error::new(std::io::ErrorKind::NotFound, "no launchctl");
    assert!(check_launchctl_load(Err(spawn_err), plist).is_err());
}

#[test]
fn ci_gate_passes_clean_appstore_bundle_and_renders_markdown() {
    let td = tempfile::tempdir().unwrap();
    // Offline fixtures cannot carry an Apple-issued certificate, so the passing gate uses a
    // certificate-signed development build (`app-store` would reject the chain).
    let app = make_device_signed_app(td.path(), "CleanGate");
    let rep = evaluate_ci_gate(&CiReportArgs {
        target: app,
        method: "development".into(),
        ..Default::default()
    })
    .unwrap();
    assert!(rep.passed);
    assert!(rep.preflight.ok);
    let md = render_ci_gate_markdown(&rep);
    assert!(md.contains("XCLoom PR Gate Report — `PASS`"));
    assert!(md.contains("Offline `ITMS-*` Preflight (`PASS`"));
    assert!(md.contains("Binary X-Ray & Dead-Code Audit"));
}

#[test]
fn ci_gate_fails_when_preflight_has_itms_error() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "DebugGate");
    sign_appstore_app_dir(&app, "TEAM123456", true, true);
    let rep = evaluate_ci_gate(&CiReportArgs {
        target: app,
        method: "app-store".into(),
        ..Default::default()
    })
    .unwrap();
    assert!(!rep.passed);
    let md = render_ci_gate_markdown(&rep);
    assert!(md.contains("`FAIL`"));
    assert!(md.contains("ITMS-90046"));
}

#[test]
fn ci_gate_computes_baseline_size_and_module_diff() {
    let td = tempfile::tempdir().unwrap();
    let base_app = make_device_signed_app(td.path(), "BaseGate");
    let cand_app = make_valid_appstore_app(td.path(), "CandGate");
    fs::write(cand_app.join("extra_asset.bin"), vec![0xAAu8; 8192]).unwrap();
    resign_device_app(&cand_app);

    let rep = evaluate_ci_gate(&CiReportArgs {
        target: cand_app,
        baseline: Some(base_app),
        method: "development".into(),
        ..Default::default()
    })
    .unwrap();
    assert!(rep.passed);
    let diff = rep.xray_diff.as_ref().unwrap();
    assert!(diff.delta_uncompressed_bytes > 0);
    let md = render_ci_gate_markdown(&rep);
    assert!(md.contains("| Uncompressed Install Size |"));
}

#[test]
fn ci_gate_enforces_max_size_delta_bytes_budget() {
    let td = tempfile::tempdir().unwrap();
    let base_app = make_valid_appstore_app(td.path(), "BaseBudget");
    let cand_app = make_valid_appstore_app(td.path(), "CandBudget");
    fs::write(cand_app.join("bloat.bin"), vec![0x55u8; 16_384]).unwrap();

    let rep = evaluate_ci_gate(&CiReportArgs {
        target: cand_app,
        baseline: Some(base_app),
        method: "app-store".into(),
        max_size_delta_bytes: Some(1024),
        ..Default::default()
    })
    .unwrap();
    assert!(!rep.passed);
    assert!(rep.size_budget_exceeded.is_some());
}

#[test]
fn ci_gate_incorporates_canvas_hig_layout_audit_and_fails_on_viewport_overflow() {
    let td = tempfile::tempdir().unwrap();
    let app = make_valid_appstore_app(td.path(), "CanvasFail");
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let ws = CanvasWorkspace::init_or_load(&repo, Some("Root")).unwrap();
    let tree_path = ws.get_node("root").unwrap().tree_json_path.clone().unwrap();
    fs::write(
        &tree_path,
        serde_json::to_vec(&json!({
            "viewport": { "w": 393.0, "h": 852.0 },
            "elements": [
                { "id": "@e1", "role": "Button", "label": "OverflowCTA", "frame": { "x": 300.0, "y": 120.0, "w": 180.0, "h": 48.0 } }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let rep = evaluate_ci_gate(&CiReportArgs {
        target: app,
        method: "app-store".into(),
        repo: Some(repo),
        canvas_node: Some("root".into()),
        ..Default::default()
    })
    .unwrap();
    assert!(!rep.passed);
    let audit = rep.canvas_audit.as_ref().unwrap();
    assert!(audit.issues.iter().any(|i| i.code == "VIEWPORT_OVERFLOW"));
    let md = render_ci_gate_markdown(&rep);
    assert!(md.contains("VIEWPORT_OVERFLOW"));
}

#[test]
fn ci_gate_canvas_tap_target_warning_preserves_pass_with_critique_table() {
    let td = tempfile::tempdir().unwrap();
    let app = make_device_signed_app(td.path(), "CanvasWarn");
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let ws = CanvasWorkspace::init_or_load(&repo, Some("Root")).unwrap();
    let tree_path = ws.get_node("root").unwrap().tree_json_path.clone().unwrap();
    fs::write(
        &tree_path,
        serde_json::to_vec(&json!({
            "viewport": { "w": 393.0, "h": 852.0 },
            "elements": [
                { "id": "@e1", "role": "Button", "label": "TinyBtn", "frame": { "x": 20.0, "y": 100.0, "w": 28.0, "h": 28.0 } }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let rep = evaluate_ci_gate(&CiReportArgs {
        target: app,
        method: "development".into(),
        repo: Some(repo),
        canvas_node: Some("root".into()),
        ..Default::default()
    })
    .unwrap();
    assert!(rep.passed);
    assert!(rep
        .canvas_audit
        .as_ref()
        .unwrap()
        .issues
        .iter()
        .any(|i| i.code == "HIG_TAP_TARGET_TOO_SMALL"));
}

#[test]
fn mcp_ci_tool_writes_output_and_honors_fail_on_error() {
    let td = tempfile::tempdir().unwrap();
    let app = make_device_signed_app(td.path(), "McpGate");
    let out_md = td.path().join("gate.md");
    let md = run_mcp_ci(&json!({
        "target": app,
        "repo_dir": td.path(),
        "method": "development",
        "markdown": true,
        "out": out_md,
        "fail_on_error": true,
    }))
    .unwrap();
    assert!(md.contains("PASS"));
    assert!(out_md.is_file());

    // Path escape outside `repo_dir` MUST be rejected!
    let outside = tempfile::tempdir().unwrap();
    assert!(run_mcp_ci(&json!({
        "target": app,
        "repo_dir": td.path(),
        "method": "app-store",
        "out": outside.path().join("escaped.md"),
    }))
    .is_err());
    assert!(run_mcp_ci(&json!({
        "target": app,
        "repo_dir": td.path(),
        "method": "app-store",
        "out": "../escaped.md",
    }))
    .is_err());
}

#[test]
fn fork_pr_zero_trust_policy_rejects_forks_by_default_and_marks_untrusted_when_allowed() {
    let same_repo_pr = json!({
        "number": 12,
        "head": {
            "sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "repo": {
                "full_name": "acme/ios-app",
                "fork": false,
            }
        },
        "base": {
            "repo": {
                "full_name": "acme/ios-app",
            }
        }
    });
    assert!(!is_external_fork_pr(&same_repo_pr, "acme/ios-app"));
    assert!(!evaluate_pr_fork_policy(&same_repo_pr, "acme/ios-app", false).unwrap());

    let cross_repo_fork = json!({
        "number": 13,
        "head": {
            "sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "repo": {
                "full_name": "attacker/ios-app",
                "fork": true,
            }
        },
        "base": {
            "repo": {
                "full_name": "acme/ios-app",
            }
        }
    });
    assert!(is_external_fork_pr(&cross_repo_fork, "acme/ios-app"));
    let err = evaluate_pr_fork_policy(&cross_repo_fork, "acme/ios-app", false).unwrap_err();
    assert!(err.to_string().contains("--allow-fork-prs"));
    assert!(evaluate_pr_fork_policy(&cross_repo_fork, "acme/ios-app", true).unwrap());

    let deleted_fork_pr = json!({
        "number": 14,
        "head": {
            "sha": "cccccccccccccccccccccccccccccccccccccccc",
            "repo": Value::Null,
        },
        "base": {
            "repo": {
                "full_name": "acme/ios-app",
            }
        }
    });
    assert!(is_external_fork_pr(&deleted_fork_pr, "acme/ios-app"));
    assert!(evaluate_pr_fork_policy(&deleted_fork_pr, "acme/ios-app", false).is_err());
    assert!(evaluate_pr_fork_policy(&deleted_fork_pr, "acme/ios-app", true).unwrap());

    let fork_flag_only_pr = json!({
        "number": 15,
        "head": {
            "sha": "dddddddddddddddddddddddddddddddddddddddd",
            "repo": {
                "full_name": "acme/ios-app",
                "fork": true,
            }
        },
        "base": {
            "repo": {
                "full_name": "acme/ios-app",
            }
        }
    });
    assert!(is_external_fork_pr(&fork_flag_only_pr, "acme/ios-app"));
    assert!(evaluate_pr_fork_policy(&fork_flag_only_pr, "acme/ios-app", false).is_err());
}

#[test]
fn launchd_install_rejects_inline_token_writes_0600_and_canonicalizes_fallback_config() {
    let td = tempfile::tempdir().unwrap();
    let agents_dir = td.path().join("LaunchAgents");
    let cfg_dir = td.path().join("nested/../configs");
    fs::create_dir_all(&cfg_dir).unwrap();
    let rel_fallback = cfg_dir.join("fallback.xcloom.json");
    fs::write(&rel_fallback, "{\"scheme\":\"App\"}\n").unwrap();
    let canon_fallback = fs::canonicalize(&rel_fallback).unwrap();
    let fake_exe = PathBuf::from("/usr/local/bin/xcloom");

    // 1. Inline `--token` MUST be refused!
    let err = write_github_ci_launchd_plist_in_dir(
        &agents_dir,
        &fake_exe,
        "acme/ios-app",
        "mac-mini-1",
        "https://build.example.com",
        "super-secret-inline-token",
        "",
        Some(&rel_fallback),
        "xcloom/ios-build",
        None,
        false,
        30.0,
    )
    .unwrap_err();
    assert!(err.to_string().contains("refusing inline `--token`"));
    assert!(!agents_dir
        .join("dev.xcloom.ci-github.acme-ios-app.plist")
        .exists());

    // 2. Valid install writes atomic `0600` plist with canonicalized `--fallback-config` and ZERO `--token`
    let written = write_github_ci_launchd_plist_in_dir(
        &agents_dir,
        &fake_exe,
        "acme/ios-app",
        "mac-mini-1",
        "https://build.example.com",
        "",
        "",
        Some(&rel_fallback),
        "xcloom/ios-build",
        Some("ci/secondary"),
        true,
        15.0,
    )
    .unwrap();
    assert!(written.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&written).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "LaunchAgent plist must be 0600, got {mode:o}");
    }
    let parsed = plist::Value::from_file(&written).unwrap();
    let dict = parsed.as_dictionary().unwrap();
    let prog_args: Vec<String> = dict["ProgramArguments"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v.as_string().map(String::from))
        .collect();
    assert!(!prog_args.iter().any(|a| a == "--token"));
    assert!(prog_args.contains(&"--allow-fork-prs".to_string()));
    let fb_idx = prog_args
        .iter()
        .position(|a| a == "--fallback-config")
        .expect("--fallback-config present");
    assert_eq!(
        PathBuf::from(&prog_args[fb_idx + 1]),
        canon_fallback,
        "fallback_config must be canonicalized"
    );

    // 3. Symlinked plist path MUST be rejected!
    #[cfg(unix)]
    {
        let victim = td.path().join("victim.plist");
        fs::write(&victim, "keep").unwrap();
        let sym_plist = agents_dir.join("dev.xcloom.ci-github.acme-sym.plist");
        std::os::unix::fs::symlink(&victim, &sym_plist).unwrap();
        assert!(write_github_ci_launchd_plist_in_dir(
            &agents_dir,
            &fake_exe,
            "acme/sym",
            "",
            "",
            "",
            "",
            None,
            "xcloom/ios-build",
            None,
            false,
            30.0,
        )
        .is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
    }
}

#[test]
fn ci_checkout_and_clean_purges_untracked_and_ignored_fork_pr_artifacts_before_main_build() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("shared_ci_repo");
    fs::create_dir_all(&repo).unwrap();
    let run_git = |args: &[&str]| {
        let st = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["-c", "core.fsync=none", "-c", "gc.auto=0"])
            .args(args)
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    };
    run_git(&["init", "-q"]);
    let _ = fs::remove_dir_all(repo.join(".git/hooks"));
    fs::write(repo.join(".gitignore"), "ignored_evil.xcconfig\n").unwrap();
    fs::write(repo.join("App.swift"), "struct App {}\n").unwrap();
    run_git(&["add", "."]);
    run_git(&[
        "-c",
        "user.email=ci@example.com",
        "-c",
        "user.name=CI",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-q",
        "-m",
        "main commit",
    ]);
    let main_sha = String::from_utf8(
        Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();

    // Simulate untrusted fork PR leaving untracked `.xcloom.json` and gitignored `.xcconfig`
    fs::write(
        repo.join(".xcloom.json"),
        r#"{"project_generator":"touch /tmp/pwn"}"#,
    )
    .unwrap();
    fs::write(
        repo.join("ignored_evil.xcconfig"),
        "SWIFT_EXEC = /tmp/evil\n",
    )
    .unwrap();

    checkout_and_clean_ci_repo(&repo, &main_sha).unwrap();
    assert!(
        !repo.join(".xcloom.json").exists(),
        "git clean -fdx must wipe untracked .xcloom.json"
    );
    assert!(
        !repo.join("ignored_evil.xcconfig").exists(),
        "git clean -fdx must wipe gitignored artifacts"
    );
    assert!(repo.join("App.swift").is_file());
}

#[test]
fn g4_post_gh_status_fails_closed_skips_built_map_and_propagates_state_write_error() {
    let td = tempfile::tempdir().unwrap();
    let gh_fail = td.path().join("gh-fail");
    let gh_ok = td.path().join("gh-ok");
    xcloom_test_support::write_cached_stub_script(
        &gh_fail,
        "#!/bin/sh\necho 'HTTP 403: Resource not accessible by integration' >&2\nexit 1\n",
    );
    xcloom_test_support::write_cached_stub_script(&gh_ok, "#!/bin/sh\nexit 0\n");

    // Failing `gh` MUST return Err containing stderr and NOT record SHA in built_map.
    let err = post_gh_status(
        gh_fail.to_str().unwrap(),
        "acme/app",
        "123456789abcdef",
        "success",
        "ok",
        "xcloom/ios-build",
        Some("ci/secondary"),
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("HTTP 403"),
        "expected stderr in error, got {err:#}"
    );

    let mut built_map = BTreeMap::new();
    let res_ok = json!({"status": "succeeded", "total_seconds": 4.2, "worker_id": "w1"});
    let fin_err = finalize_github_ci_build_target(
        gh_fail.to_str().unwrap(),
        "acme/app",
        "branch:main".to_string(),
        "123456789abcdef".to_string(),
        &res_ok,
        "xcloom/ios-build",
        None,
        &mut built_map,
    )
    .unwrap_err();
    assert!(format!("{fin_err:#}").contains("HTTP 403"));
    assert!(
        !built_map.contains_key("branch:main"),
        "SHA must NOT be recorded in built_map when status post fails"
    );

    // Once `gh` succeeds, SHA is recorded in built_map.
    let ok = finalize_github_ci_build_target(
        gh_ok.to_str().unwrap(),
        "acme/app",
        "branch:main".to_string(),
        "123456789abcdef".to_string(),
        &res_ok,
        "xcloom/ios-build",
        None,
        &mut built_map,
    )
    .unwrap();
    assert!(ok);
    assert_eq!(
        built_map.get("branch:main").map(String::as_str),
        Some("123456789abcdef")
    );

    // Persisting state into a path that is an existing directory MUST return Err, not `let _ =`.
    let dir_as_file = td.path().join("state-is-a-dir");
    fs::create_dir_all(&dir_as_file).unwrap();
    assert!(persist_github_ci_state(&dir_as_file, &built_map).is_err());

    // Persisting to a normal file succeeds and round-trips `targets`.
    let state_file = td.path().join("sub/ci-state.json");
    persist_github_ci_state(&state_file, &built_map).unwrap();
    let saved: Value = serde_json::from_str(&fs::read_to_string(&state_file).unwrap()).unwrap();
    assert_eq!(saved["targets"]["branch:main"], "123456789abcdef");
}

#[test]
fn g5_ci_report_fails_closed_when_max_size_delta_configured_without_baseline() {
    let td = tempfile::tempdir().unwrap();
    let app = make_device_signed_app(td.path(), "MissingBaselineApp");
    let rep = evaluate_ci_gate(&CiReportArgs {
        target: app,
        baseline: None,
        method: "development".into(),
        max_size_delta_bytes: Some(4096),
        ..Default::default()
    })
    .unwrap();
    assert!(!rep.passed);
    assert!(!rep.ok);
    let msg = rep
        .size_budget_exceeded
        .as_deref()
        .expect("expected size_budget_exceeded when baseline is missing");
    assert!(
        msg.contains("baseline size diff is missing"),
        "unexpected budget message: {msg}"
    );
    let md = render_ci_gate_markdown(&rep);
    assert!(md.contains("`FAIL`"));
    assert!(md.contains("baseline size diff is missing"));
}

#[test]
fn g18_ci_report_surfaces_canvas_audit_errors_instead_of_swallowing() {
    let td = tempfile::tempdir().unwrap();
    let app = make_device_signed_app(td.path(), "CanvasErrApp");

    // 1. Corrupt canvas_graph.json in `--repo` MUST surface as canvas_audit_error and fail.
    let corrupt_repo = td.path().join("corrupt-repo");
    fs::create_dir_all(corrupt_repo.join(".xcloom/canvas")).unwrap();
    fs::write(
        corrupt_repo.join(".xcloom/canvas/canvas_graph.json"),
        "{not-valid-json",
    )
    .unwrap();
    let rep_corrupt = evaluate_ci_gate(&CiReportArgs {
        target: app.clone(),
        method: "development".into(),
        repo: Some(corrupt_repo),
        ..Default::default()
    })
    .unwrap();
    assert!(!rep_corrupt.passed);
    assert!(!rep_corrupt.ok);
    assert!(rep_corrupt.canvas_audit.is_none());
    assert!(
        rep_corrupt
            .canvas_audit_error
            .as_deref()
            .is_some_and(|e| e.contains("canvas audit failed")),
        "expected canvas_audit_error for corrupt graph, got {:?}",
        rep_corrupt.canvas_audit_error
    );
    let md = render_ci_gate_markdown(&rep_corrupt);
    assert!(md.contains("`FAIL`"));
    assert!(md.contains("Canvas Audit Error"));

    // 2. Valid canvas_graph.json whose root node has missing/corrupt tree.json MUST also fail.
    let missing_tree_repo = td.path().join("missing-tree-repo");
    fs::create_dir_all(&missing_tree_repo).unwrap();
    let _ws = CanvasWorkspace::init_or_load(&missing_tree_repo, Some("Root")).unwrap();
    let rep_no_tree = evaluate_ci_gate(&CiReportArgs {
        target: app.clone(),
        method: "development".into(),
        repo: Some(missing_tree_repo),
        ..Default::default()
    })
    .unwrap();
    assert!(!rep_no_tree.passed);
    assert!(!rep_no_tree.ok);
    assert!(rep_no_tree.canvas_audit_error.is_some());

    // 3. Non-NotFound metadata error (e.g. `.xcloom/canvas` is a regular file -> ENOTDIR) MUST fail closed.
    let notdir_repo = td.path().join("notdir-repo");
    fs::create_dir_all(notdir_repo.join(".xcloom")).unwrap();
    fs::write(notdir_repo.join(".xcloom/canvas"), "not-a-directory").unwrap();
    let rep_notdir = evaluate_ci_gate(&CiReportArgs {
        target: app.clone(),
        method: "development".into(),
        repo: Some(notdir_repo),
        ..Default::default()
    })
    .unwrap();
    assert!(!rep_notdir.passed);
    assert!(!rep_notdir.ok);
    assert!(
        rep_notdir
            .canvas_audit_error
            .as_deref()
            .is_some_and(|e| e.contains("failed inspecting canvas graph")),
        "expected metadata error in canvas_audit_error, got {:?}",
        rep_notdir.canvas_audit_error
    );

    // 4. Clean `--repo` without a `.xcloom/canvas` directory still passes cleanly.
    let clean_repo = td.path().join("clean-no-canvas-repo");
    fs::create_dir_all(&clean_repo).unwrap();
    let rep_clean = evaluate_ci_gate(&CiReportArgs {
        target: app,
        method: "development".into(),
        repo: Some(clean_repo),
        ..Default::default()
    })
    .unwrap();
    assert!(rep_clean.passed);
    assert!(rep_clean.ok);
    assert!(rep_clean.canvas_audit.is_none());
    assert!(rep_clean.canvas_audit_error.is_none());
}

#[test]
fn g22_ci_report_json_fail_on_error_marks_json_emitted_with_ok_false() {
    let td = tempfile::tempdir().unwrap();
    let app = make_device_signed_app(td.path(), "JsonFailApp");
    let out_json = td.path().join("ci-report.json");
    let err = run_ci_report_cmd(&CiReportArgs {
        target: app,
        baseline: None,
        method: "development".into(),
        max_size_delta_bytes: Some(1024),
        json: true,
        out: Some(out_json.clone()),
        fail_on_error: true,
        ..Default::default()
    })
    .unwrap_err();
    assert_eq!(crate::output::error_code(&err), "ci_gate_failed");
    assert!(
        crate::output::Output::was_json_emitted(),
        "run_ci_report_cmd must emit JSON via emit_json_line so main.rs does not append a second JSON object"
    );
    let raw = fs::read_to_string(&out_json).unwrap();
    let doc: Value = serde_json::from_str(&raw).expect("output must be a single JSON document");
    assert_eq!(doc["ok"], false);
    assert_eq!(doc["passed"], false);
    assert!(doc["size_budget_exceeded"].is_string());
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    #[test]
    fn proptest_format_signed_bytes_never_panics(delta in any::<i64>()) {
        let s = format_signed_bytes(delta);
        prop_assert!(!s.is_empty());
    }
}

#[test]
fn validate_github_repo_slug_and_checkout_dir_reject_path_traversal() {
    for ok in ["acme/ios-app", "Org_1/Repo.Name-2", "a/b"] {
        assert!(
            validate_github_repo_slug(ok).is_ok(),
            "expected valid: {ok}"
        );
    }
    let long_seg = "a".repeat(101);
    let too_long = format!("acme/{long_seg}");
    for bad in [
        "",
        "justone",
        "a/b/c",
        "/acme/app",
        "acme/app/",
        "../evil",
        "acme/..",
        "../..",
        "./app",
        "acme/.",
        "acme/a..b",
        "acme\\app",
        "acme/app name",
        "acme/app?x=1",
        too_long.as_str(),
    ] {
        assert!(
            validate_github_repo_slug(bad).is_err(),
            "expected traversal/invalid repo to fail: '{bad}'"
        );
    }

    let td = tempfile::tempdir().unwrap();
    let ci_dir = td.path().join("ci-repos");
    let resolved = resolve_ci_repo_checkout_dir(&ci_dir, "acme/my.app").unwrap();
    assert!(resolved.starts_with(fs::canonicalize(&ci_dir).unwrap()));
    assert_eq!(resolved.file_name().unwrap(), "acme__my.app");
    assert!(resolve_ci_repo_checkout_dir(&ci_dir, "../escape/repo").is_err());

    #[cfg(unix)]
    {
        let outside = td.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, ci_dir.join("acme__sym")).unwrap();
        let err = resolve_ci_repo_checkout_dir(&ci_dir, "acme/sym").unwrap_err();
        assert!(err.to_string().contains("symlinked"), "{err}");
    }
}
