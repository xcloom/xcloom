//! Unit and integration tests for `xcloom verify pr` and MCP `xcloom_verify` (`action: "pr"`).

use super::*;
use crate::Cli;
use clap::Parser;
use serde_json::json;
use std::fs;
use std::process::Command;

fn run_git(dir: &Path, args: &[&str]) {
    let st = Command::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "core.fsync=none",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "gc.auto=0",
        ])
        .args(args)
        .status()
        .expect("spawn git");
    assert!(st.success(), "git {args:?} failed in {}", dir.display());
}

fn git_output(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "core.fsync=none",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "gc.auto=0",
        ])
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed in {}",
        dir.display()
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn git_commit_all(dir: &Path, msg: &str) {
    run_git(dir, &["add", "."]);
    run_git(
        dir,
        &[
            "-c",
            "user.email=test@example.com",
            "-c",
            "user.name=Test",
            "commit",
            "-q",
            "-m",
            msg,
        ],
    );
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

fn populate_two_commit_repo(dir: &Path, with_checklist: bool) {
    fs::create_dir_all(dir.join("src")).unwrap();
    if with_checklist {
        fs::create_dir_all(dir.join("architecture")).unwrap();
        fs::write(
            dir.join("architecture/reliability-checklist.json"),
            "{\"version\":1,\"items\":[]}\n",
        )
        .unwrap();
    }
    fs::write(dir.join("REVIEW.md"), "# Review\n").unwrap();
    fs::write(
        dir.join("src/lib.rs"),
        "#[cfg(test)]\nmod tests {\n    #[test]\n    fn keep_me() {}\n}\n",
    )
    .unwrap();
    run_git(dir, &["init", "-q", "-b", "main"]);
    let _ = fs::remove_dir_all(dir.join(".git/hooks"));
    git_commit_all(dir, "base commit");

    fs::write(dir.join("src/notes.txt"), "pr change\n").unwrap();
    git_commit_all(dir, "head commit");
}

fn build_template_two_commit_repo(with_checklist: bool) -> tempfile::TempDir {
    let td = tempfile::tempdir().unwrap();
    populate_two_commit_repo(td.path(), with_checklist);
    td
}

fn init_temp_git_repo_with_two_commits(dir: &Path, with_checklist: bool) {
    let is_empty = !dir.exists()
        || fs::read_dir(dir)
            .map(|mut it| it.next().is_none())
            .unwrap_or(false);
    if !is_empty {
        populate_two_commit_repo(dir, with_checklist);
        return;
    }
    static PLAIN: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    static WITH_CHECKLIST: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    let tmpl = if with_checklist {
        WITH_CHECKLIST.get_or_init(|| build_template_two_commit_repo(true))
    } else {
        PLAIN.get_or_init(|| build_template_two_commit_repo(false))
    };
    copy_dir_recursive(tmpl.path(), dir);
}

#[test]
fn build_verify_pr_plan_covers_local_cloud_no_test_optional_steps_and_fail_fast() {
    let local_opts = VerifyPrOptions {
        repo: PathBuf::from("/tmp/app"),
        fail_fast: true,
        ..VerifyPrOptions::default()
    };
    let local_plan = build_verify_pr_plan(&local_opts, "origin/main", Some("MyApp"));
    assert_eq!(local_plan.execution_mode, VerifyPrExecutionMode::Local);
    assert_eq!(local_plan.base, "origin/main");
    assert_eq!(local_plan.scheme.as_deref(), Some("MyApp"));
    assert!(!local_plan.no_test);
    assert!(local_plan.fail_fast);
    let local_kinds: Vec<VerifyPrStepKind> = local_plan.steps.iter().map(|s| s.kind).collect();
    assert_eq!(
        local_kinds,
        vec![
            VerifyPrStepKind::Checklist,
            VerifyPrStepKind::Build,
            VerifyPrStepKind::Test,
        ]
    );
    assert_eq!(local_plan.steps[1].mode, "local");

    // Remote without --no-test MUST still include Test so tests are never silently omitted.
    let cloud_with_test = VerifyPrOptions {
        repo: PathBuf::from("/tmp/app"),
        remote: true,
        ..VerifyPrOptions::default()
    };
    let cloud_test_plan = build_verify_pr_plan(&cloud_with_test, "origin/main", Some("MyApp"));
    let cloud_test_kinds: Vec<VerifyPrStepKind> =
        cloud_test_plan.steps.iter().map(|s| s.kind).collect();
    assert_eq!(
        cloud_test_kinds,
        vec![
            VerifyPrStepKind::Checklist,
            VerifyPrStepKind::Build,
            VerifyPrStepKind::Test,
        ]
    );
    assert_eq!(cloud_test_plan.steps[2].mode, "remote");

    // Remote with explicit --no-test + all optional steps.
    let cloud_opts = VerifyPrOptions {
        repo: PathBuf::from("/tmp/app"),
        remote: true,
        no_test: true,
        xray: true,
        matrix: true,
        diff_ui: true,
        preflight: true,
        upload: true,
        udid: Some("11111111-2222-3333-4444-555555555555".to_string()),
        fail_fast: false,
        ..VerifyPrOptions::default()
    };
    let cloud_plan = build_verify_pr_plan(&cloud_opts, "HEAD~1", Some("MyApp"));
    assert_eq!(cloud_plan.execution_mode, VerifyPrExecutionMode::Remote);
    assert!(cloud_plan.no_test);
    assert!(!cloud_plan.fail_fast);
    let cloud_kinds: Vec<VerifyPrStepKind> = cloud_plan.steps.iter().map(|s| s.kind).collect();
    assert_eq!(
        cloud_kinds,
        vec![
            VerifyPrStepKind::Checklist,
            VerifyPrStepKind::Build,
            VerifyPrStepKind::Xray,
            VerifyPrStepKind::Matrix,
            VerifyPrStepKind::DiffUi,
            VerifyPrStepKind::Preflight,
            VerifyPrStepKind::Upload,
        ]
    );
    assert_eq!(cloud_plan.steps[1].mode, "remote");
    assert!(cloud_plan.steps[1]
        .command_preview
        .contains("--download-app"));
    assert_eq!(cloud_plan.steps[2].role, VerifyPrStepRole::Report);
    assert!(cloud_plan.steps[3].command_preview.contains("--udid"));
    assert!(cloud_plan.steps[4].command_preview.contains("HEAD~1..HEAD"));
    assert_eq!(cloud_plan.steps[6].mode, "cloud");
}

#[test]
fn summarize_verify_pr_outcome_requires_all_steps_passed() {
    assert!(!summarize_verify_pr_outcome(&[]).ok);

    let mk = |kind: VerifyPrStepKind, status: VerifyPrStepStatus| VerifyPrStepResult {
        kind,
        role: kind.role(),
        name: kind.as_str().to_string(),
        status,
        ok: status.is_passed(),
        duration_ms: 1,
        summary: String::new(),
        error_code: None,
        error: None,
        details: None,
    };

    let all_pass = [
        mk(VerifyPrStepKind::Checklist, VerifyPrStepStatus::Passed),
        mk(VerifyPrStepKind::Build, VerifyPrStepStatus::Passed),
    ];
    let summary_ok = summarize_verify_pr_outcome(&all_pass);
    assert!(summary_ok.ok);
    assert_eq!(summary_ok.passed, 2);

    let with_unavail = [
        mk(VerifyPrStepKind::Checklist, VerifyPrStepStatus::Passed),
        mk(VerifyPrStepKind::Matrix, VerifyPrStepStatus::Unavailable),
    ];
    let summary_unavail = summarize_verify_pr_outcome(&with_unavail);
    assert!(!summary_unavail.ok);
    assert_eq!(summary_unavail.unavailable, 1);

    let with_skip = [
        mk(VerifyPrStepKind::Checklist, VerifyPrStepStatus::Failed),
        mk(VerifyPrStepKind::Build, VerifyPrStepStatus::SkippedFailFast),
    ];
    let summary_skip = summarize_verify_pr_outcome(&with_skip);
    assert!(!summary_skip.ok);
    assert_eq!(summary_skip.failed, 1);
    assert_eq!(summary_skip.skipped, 1);
}

#[test]
fn cli_parses_verify_pr_with_all_flags_cloud_alias_and_no_test() {
    let cli = Cli::try_parse_from([
        "xcloom",
        "verify",
        "pr",
        "--repo",
        "/tmp/demo",
        "--base",
        "main",
        "--scheme",
        "DemoApp",
        "--cloud",
        "--no-test",
        "--matrix",
        "--diff-ui",
        "--xray",
        "--preflight",
        "--upload",
        "--udid",
        "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
        "--fail-fast",
        "--json",
    ])
    .expect("parse xcloom verify pr");

    let crate::Commands::Analysis(crate::AnalysisCommands::Verify(v)) = cli.cmd else {
        panic!("expected Commands::Analysis(AnalysisCommands::Verify)");
    };
    let crate::verify_cli::VerifySub::Pr(pr) = v.sub else {
        panic!("expected VerifySub::Pr");
    };
    let opts: VerifyPrOptions = (*pr).into();
    assert_eq!(opts.repo, PathBuf::from("/tmp/demo"));
    assert_eq!(opts.base.as_deref(), Some("main"));
    assert_eq!(opts.scheme.as_deref(), Some("DemoApp"));
    assert!(opts.remote);
    assert!(opts.no_test);
    assert!(opts.matrix);
    assert!(opts.diff_ui);
    assert!(opts.xray);
    assert!(opts.preflight);
    assert!(opts.upload);
    assert_eq!(
        opts.udid.as_deref(),
        Some("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")
    );
    assert!(opts.fail_fast);
    assert!(opts.json);
}

#[test]
fn resolve_pr_base_ref_uses_merge_base_surfaces_fallback_warning_and_discovers_scheme() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_temp_git_repo_with_two_commits(&repo, true);

    // 1. Omitted --base falls back from missing origin/main to HEAD~1 with an explicit warning.
    let fallback = resolve_pr_base_ref(&repo, None).unwrap();
    assert_eq!(fallback.base_ref, FALLBACK_PR_BASE_REF);
    assert_eq!(fallback.base_tip_commit.len(), 40);
    assert_eq!(fallback.merge_base_commit, fallback.base_tip_commit);
    assert!(fallback.used_fallback_base);
    assert!(
        fallback
            .warnings
            .iter()
            .any(|w| w.contains("origin/main") && w.contains("HEAD~1")),
        "expected fallback warning, got {:?}",
        fallback.warnings
    );

    // 2. Explicit bogus --base MUST fail closed instead of falling back.
    let err = resolve_pr_base_ref(&repo, Some("origin/does-not-exist")).unwrap_err();
    assert_eq!(error_code(&err), "invalid_base_ref");

    // 3. Diverged branches: `main` adds a new #[test] after the PR branch forked.
    //    `merge-base` MUST resolve to the fork point so the unrelated main test is NOT
    //    miscounted as a deleted test on the PR branch.
    let fork_sha = git_output(&repo, &["rev-parse", "HEAD"]);
    run_git(&repo, &["checkout", "-q", "-b", "feat/pr-branch"]);
    fs::write(
        repo.join("src/pr_feature.rs"),
        "pub fn pr_val() -> i32 { 1 }\n",
    )
    .unwrap();
    git_commit_all(&repo, "pr feature commit");

    run_git(&repo, &["checkout", "-q", "main"]);
    fs::write(
        repo.join("src/main_other_tests.rs"),
        "#[cfg(test)]\nmod other {\n    #[test]\n    fn added_on_main_later() {}\n}\n",
    )
    .unwrap();
    git_commit_all(&repo, "unrelated commit on main adding a test");
    let main_tip = git_output(&repo, &["rev-parse", "main"]);
    assert_ne!(main_tip, fork_sha);

    run_git(&repo, &["checkout", "-q", "feat/pr-branch"]);
    let resolved_main = resolve_pr_base_ref(&repo, Some("main")).unwrap();
    assert_eq!(resolved_main.base_tip_commit, main_tip);
    assert_eq!(resolved_main.merge_base_commit, fork_sha);
    assert!(!resolved_main.used_fallback_base);

    let step = run_checklist_step(&repo, &resolved_main.merge_base_commit, false);
    assert!(
        step.ok,
        "merge-base checklist must not misflag unrelated tests added on main: {step:?}"
    );

    // 4. Scheme auto-discovery prefers explicit override, then .xcloom.json.
    fs::write(repo.join(".xcloom.json"), "{\"scheme\":\"FromConfig\"}\n").unwrap();
    assert_eq!(
        discover_pr_scheme(&repo, None).as_deref(),
        Some("FromConfig")
    );
    assert_eq!(
        discover_pr_scheme(&repo, Some("ExplicitScheme")).as_deref(),
        Some("ExplicitScheme")
    );
}

#[tokio::test]
async fn uncommitted_ui_edit_with_diff_ui_returns_unavailable_and_ok_false() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(
        repo.join("Sources/ContentView.swift"),
        "struct ContentView { let title = \"Before\" }\n",
    )
    .unwrap();
    init_temp_git_repo_with_two_commits(&repo, true);

    // Uncommitted SwiftUI edit relative to HEAD.
    fs::write(
        repo.join("Sources/ContentView.swift"),
        "struct ContentView { let title = \"After\" }\n",
    )
    .unwrap();

    let opts = VerifyPrOptions {
        repo: repo.clone(),
        base: Some("HEAD~1".to_string()),
        scheme: Some("App".to_string()),
        remote: true,
        diff_ui: true,
        no_test: true,
        fail_fast: false,
        ..VerifyPrOptions::default()
    };
    let report = execute_verify_pr(&opts, false).await.unwrap();
    assert!(!report.ok);
    let diff_step = report
        .steps
        .iter()
        .find(|s| s.kind == VerifyPrStepKind::DiffUi)
        .expect("diff_ui step present");
    assert_eq!(diff_step.status, VerifyPrStepStatus::Unavailable);
    assert!(!diff_step.ok);
    assert_eq!(diff_step.error_code.as_deref(), Some("dirty_working_tree"));
    assert!(
        diff_step
            .summary
            .contains("working tree has uncommitted changes"),
        "{}",
        diff_step.summary
    );
    assert!(
        diff_step.summary.contains("Sources/ContentView.swift"),
        "{}",
        diff_step.summary
    );
}

#[tokio::test]
async fn remote_without_no_test_marks_test_unavailable_and_ok_false() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_temp_git_repo_with_two_commits(&repo, true);

    let iso_home = td.path().join("home");
    fs::create_dir_all(&iso_home).unwrap();
    let mut env = xcloom_test_support::EnvGuard::cleared(&[
        "XCLOOM_TOKEN",
        "XCLOOM_CLOUD_URL",
        "XCLOOM_URL",
        "XCLOOM_ALLOW_RULE_EDIT",
    ]);
    env.set("HOME", iso_home.to_str().unwrap());
    env.set("XDG_CONFIG_HOME", iso_home.to_str().unwrap());

    let opts = VerifyPrOptions {
        repo: repo.clone(),
        base: Some("HEAD~1".to_string()),
        remote: true,
        no_test: false,
        fail_fast: false,
        ..VerifyPrOptions::default()
    };
    let report = execute_verify_pr(&opts, false).await.unwrap();
    assert!(!report.ok);
    let test_step = report
        .steps
        .iter()
        .find(|s| s.kind == VerifyPrStepKind::Test)
        .expect("remote verify pr without --no-test must include test step");
    assert_eq!(test_step.status, VerifyPrStepStatus::Unavailable);
    assert!(!test_step.ok);
    assert_eq!(
        test_step.error_code.as_deref(),
        Some("remote_tests_unavailable")
    );
    assert!(
        test_step.summary.contains("--no-test"),
        "{}",
        test_step.summary
    );

    let opt_out = VerifyPrOptions {
        no_test: true,
        ..opts
    };
    let opt_out_rep = execute_verify_pr(&opt_out, false).await.unwrap();
    assert!(opt_out_rep.no_test);
    assert!(opt_out_rep
        .steps
        .iter()
        .all(|s| s.kind != VerifyPrStepKind::Test));
    assert!(
        opt_out_rep.warnings.iter().any(|w| w.contains("--no-test")),
        "{:?}",
        opt_out_rep.warnings
    );
}

#[tokio::test]
async fn execute_verify_pr_runs_real_checklist_and_fails_explicitly_on_missing_project_and_unauth_upload(
) {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_temp_git_repo_with_two_commits(&repo, true);

    let iso_home = td.path().join("home");
    fs::create_dir_all(&iso_home).unwrap();
    let mut env = xcloom_test_support::EnvGuard::cleared(&[
        "XCLOOM_TOKEN",
        "XCLOOM_CLOUD_URL",
        "XCLOOM_URL",
        "XCLOOM_BUILD_ID",
        "XCLOOM_ALLOW_RULE_EDIT",
    ]);
    env.set("HOME", iso_home.to_str().unwrap());
    env.set("XDG_CONFIG_HOME", iso_home.to_str().unwrap());

    let opts = VerifyPrOptions {
        repo: repo.clone(),
        xray: true,
        preflight: true,
        upload: true,
        ..VerifyPrOptions::default()
    };
    let report = execute_verify_pr(&opts, false).await.unwrap();
    assert!(!report.ok);
    assert!(!report.passed);
    assert_eq!(report.base, FALLBACK_PR_BASE_REF);
    assert!(report.used_fallback_base);
    assert!(report
        .warnings
        .iter()
        .any(|w| w.contains("origin/main") && w.contains("HEAD~1")));
    assert_eq!(report.steps[0].kind, VerifyPrStepKind::Checklist);
    assert_eq!(report.steps[0].status, VerifyPrStepStatus::Passed);
    assert_eq!(report.steps[1].kind, VerifyPrStepKind::Build);
    assert!(!report.steps[1].ok);
    let xray_step = report
        .steps
        .iter()
        .find(|s| s.kind == VerifyPrStepKind::Xray)
        .unwrap();
    assert_eq!(xray_step.status, VerifyPrStepStatus::Unavailable);
    assert_eq!(xray_step.role, VerifyPrStepRole::Report);
    assert_eq!(
        report
            .steps
            .iter()
            .find(|s| s.kind == VerifyPrStepKind::Preflight)
            .unwrap()
            .status,
        VerifyPrStepStatus::Unavailable
    );
    let upload_step = report
        .steps
        .iter()
        .find(|s| s.kind == VerifyPrStepKind::Upload)
        .unwrap();
    assert_eq!(upload_step.status, VerifyPrStepStatus::Failed);
    assert_eq!(
        upload_step.error_code.as_deref(),
        Some(xcloom_core::config::LOGIN_REQUIRED_CODE)
    );

    let v = serde_json::to_value(&report).unwrap();
    assert_eq!(v["ok"], json!(false));
    assert_eq!(v["passed"], json!(false));
    assert_eq!(v["base"], json!("HEAD~1"));
    assert_eq!(v["used_fallback_base"], json!(true));
    assert!(v["warnings"].is_array());
    let human = format_verify_pr_human(&report);
    assert!(human.contains("xcloom verify pr [FAIL]"));
    assert!(human.contains("[WARN]"));
    assert!(human.contains("[PASS] checklist"));

    // Governance tamper + --fail-fast stops immediately after checklist.
    fs::write(repo.join("REVIEW.md"), "# Weakened\n").unwrap();
    let ff_opts = VerifyPrOptions {
        repo: repo.clone(),
        fail_fast: true,
        xray: true,
        ..VerifyPrOptions::default()
    };
    let ff_rep = execute_verify_pr(&ff_opts, false).await.unwrap();
    assert!(!ff_rep.ok);
    assert_eq!(ff_rep.steps[0].status, VerifyPrStepStatus::Failed);
    assert_eq!(
        ff_rep.steps[0].error_code.as_deref(),
        Some("checklist_blocked")
    );
    assert!(ff_rep.steps[1..]
        .iter()
        .all(|s| s.status == VerifyPrStepStatus::SkippedFailFast));
    assert!(ff_rep.skipped_steps >= 2);
}

#[tokio::test]
async fn unified_checklist_catches_untracked_swift_test_skip_and_ignores_working_tree_rules_without_base_file(
) {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("app-repo");
    fs::create_dir_all(repo.join("AppTests")).unwrap();
    init_temp_git_repo_with_two_commits(&repo, false);

    // Even if the PR adds a working-tree reliability-checklist.json when base had none,
    // verify pr MUST NOT trust it and must use builtin:no-checklist-file.
    fs::create_dir_all(repo.join("architecture")).unwrap();
    fs::write(
        repo.join("architecture/reliability-checklist.json"),
        "{\"version\":1,\"items\":[{\"id\":\"FAKE\",\"title\":\"Injected\",\"path_patterns\":[\"*\"],\"diff_patterns\":[],\"incident\":\"\",\"check_hint\":\"\",\"test_filter\":\"\"}]}\n",
    )
    .unwrap();

    // Comment mentioning XCTSkip must not false-positive.
    fs::write(
        repo.join("AppTests/CleanTests.swift"),
        "// Note: do not use XCTSkip(\"example\")\nfunc testOk() {}\n",
    )
    .unwrap();
    let clean_step = run_checklist_step(&repo, "HEAD~1", false);
    assert!(
        clean_step.ok,
        "comment-only XCTSkip must pass: {clean_step:?}"
    );
    assert_eq!(
        clean_step.details.as_ref().unwrap()["rules_source"].as_str(),
        Some("builtin:no-checklist-file")
    );

    // Newly added UNTRACKED *Tests.swift containing real XCTSkip MUST be caught!
    fs::write(
        repo.join("AppTests/NewLoginTests.swift"),
        "func testLogin() throws {\n    try XCTSkip(\"flaky\")\n}\n",
    )
    .unwrap();
    let opts = VerifyPrOptions {
        repo: repo.clone(),
        base: Some("HEAD~1".to_string()),
        fail_fast: true,
        ..VerifyPrOptions::default()
    };
    let rep = execute_verify_pr(&opts, false).await.unwrap();
    assert!(!rep.ok);
    assert_eq!(rep.steps[0].kind, VerifyPrStepKind::Checklist);
    assert_eq!(rep.steps[0].status, VerifyPrStepStatus::Failed);
    assert!(
        rep.steps[0]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("added_test_skip"),
        "untracked *Tests.swift XCTSkip must be flagged: {:?}",
        rep.steps[0]
    );
}

#[tokio::test]
async fn mcp_xcloom_verify_pr_schema_shared_options_and_allow_local_rules_bypass_blocked() {
    let tools = crate::mcp_server::mcp_tools_schema();
    let verify_tool = tools
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"].as_str() == Some("xcloom_verify"))
        .expect("xcloom_verify tool present");
    let props = verify_tool["inputSchema"]["properties"]
        .as_object()
        .expect("properties object");
    let actions: Vec<&str> = props["action"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(actions.contains(&"pr"), "actions: {actions:?}");
    for expected_prop in [
        "base",
        "scheme",
        "remote",
        "no_test",
        "matrix",
        "diff_ui",
        "xray",
        "preflight",
        "upload",
        "udid",
        "fail_fast",
    ] {
        assert!(
            props.contains_key(expected_prop),
            "xcloom_verify schema missing property `{expected_prop}`"
        );
    }

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_temp_git_repo_with_two_commits(&repo, true);

    // Ensure host XCLOOM_ALLOW_RULE_EDIT is cleared.
    let _env = xcloom_test_support::EnvGuard::cleared(&["XCLOOM_ALLOW_RULE_EDIT"]);

    // Verify shared VerifyPrOptions deserializes directly from MCP JSON.
    let (parsed_opts, extra_warnings) = parse_mcp_verify_pr_options(&json!({
        "action": "pr",
        "repo_dir": repo,
        "base": "HEAD~1",
        "scheme": "Demo",
        "remote": true,
        "no_test": true,
        "xray": true,
        "allow_local_rules": true,
        "fail_fast": true
    }))
    .unwrap();
    assert_eq!(parsed_opts.base.as_deref(), Some("HEAD~1"));
    assert_eq!(parsed_opts.scheme.as_deref(), Some("Demo"));
    assert!(parsed_opts.remote);
    assert!(parsed_opts.no_test);
    assert!(parsed_opts.xray);
    assert!(parsed_opts.fail_fast);
    assert!(extra_warnings
        .iter()
        .any(|w| w.contains("allow_local_rules is ignored")));

    // Governance tamper MUST STILL be caught even when MCP caller sends allow_local_rules: true!
    fs::write(repo.join("REVIEW.md"), "# Tampered\n").unwrap();
    let req = json!({
        "jsonrpc": "2.0",
        "id": 901,
        "method": "tools/call",
        "params": {
            "name": "xcloom_verify",
            "arguments": {
                "action": "pr",
                "repo_dir": repo,
                "base": "HEAD~1",
                "cloud": true,
                "no_test": true,
                "allow_local_rules": true,
                "fail_fast": true
            }
        }
    });
    let resp = crate::mcp_server::handle_mcp_request(&req, &tools)
        .await
        .unwrap();
    let result = &resp["result"];
    assert_eq!(result["isError"], json!(true), "{result}");
    let doc: Value = serde_json::from_str(result["content"][0]["text"].as_str().unwrap())
        .expect("JSON verify pr report");
    assert_eq!(doc["ok"], json!(false));
    assert_eq!(doc["execution_mode"], json!("remote"));
    assert_eq!(doc["no_test"], json!(true));
    assert_eq!(doc["fail_fast"], json!(true));
    assert_eq!(doc["steps"][0]["kind"], json!("checklist"));
    assert_eq!(doc["steps"][0]["status"], json!("failed"));
    assert_eq!(doc["steps"][0]["error_code"], json!("checklist_blocked"));
    assert!(
        doc["steps"][0]["error"]
            .as_str()
            .unwrap_or("")
            .contains("governance_tamper"),
        "MCP allow_local_rules: true must not bypass governance_tamper: {doc}"
    );
    assert_eq!(doc["steps"][1]["status"], json!("skipped_fail_fast"));
    assert_eq!(doc["error"]["code"], json!("verify_pr_failed"));
    assert!(doc["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w.as_str().unwrap_or("").contains("allow_local_rules")));
}

#[test]
fn xray_step_reports_informational_role_and_no_budget_gate() {
    let td = tempfile::tempdir().unwrap();
    let app_dir = td.path().join("Sample.app");
    fs::create_dir_all(&app_dir).unwrap();
    fs::write(
        app_dir.join("Info.plist"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\
         <plist version=\"1.0\"><dict>\
         <key>CFBundleIdentifier</key><string>com.xcloom.unit</string>\
         <key>CFBundleShortVersionString</key><string>1.0</string>\
         <key>CFBundleVersion</key><string>1</string>\
         </dict></plist>\n",
    )
    .unwrap();
    fs::write(app_dir.join("payload.bin"), vec![0u8; 256]).unwrap();

    let (step, rep) = run_xray_step(Some(&app_dir));
    assert_eq!(step.role, VerifyPrStepRole::Report);
    assert_eq!(step.status, VerifyPrStepStatus::Passed);
    assert!(step.ok);
    assert!(rep.is_some());
    assert!(
        step.summary.contains("no budget gate configured"),
        "{}",
        step.summary
    );
    let details = step.details.as_ref().unwrap();
    assert_eq!(details["informational_only"], json!(true));
    assert_eq!(details["budget_checked"], json!(false));
}

#[tokio::test]
async fn tracked_xcodeproj_and_xcworkspace_edits_block_diff_ui_as_dirty_working_tree() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(repo.join("App.xcodeproj")).unwrap();
    fs::create_dir_all(repo.join("App.xcworkspace/xcshareddata/swiftpm")).unwrap();
    fs::write(
        repo.join("App.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{ archiveVersion = 1; }\n",
    )
    .unwrap();
    fs::write(
        repo.join("App.xcworkspace/xcshareddata/swiftpm/Package.resolved"),
        "{\"pins\":[],\"version\":2}\n",
    )
    .unwrap();
    init_temp_git_repo_with_two_commits(&repo, true);

    // Untracked Xcode xcuserdata noise inside .xcodeproj must NOT mark the working tree dirty.
    fs::create_dir_all(repo.join("App.xcodeproj/xcuserdata/dev.xcuserdatad")).unwrap();
    fs::write(
        repo.join("App.xcodeproj/xcuserdata/dev.xcuserdatad/UserInterfaceState.xcuserstate"),
        "ephemeral-ui-state",
    )
    .unwrap();
    assert!(
        working_tree_dirty_files(&repo).unwrap().is_empty(),
        "untracked xcuserdata inside .xcodeproj must be ignored"
    );

    // Uncommitted edits to tracked .xcodeproj/.xcworkspace files MUST block --diff-ui.
    fs::write(
        repo.join("App.xcodeproj/project.pbxproj"),
        "// !$*UTF8*$!\n{ archiveVersion = 1; objectVersion = 56; }\n",
    )
    .unwrap();
    fs::write(
        repo.join("App.xcworkspace/xcshareddata/swiftpm/Package.resolved"),
        "{\"pins\":[{\"identity\":\"demo\"}],\"version\":2}\n",
    )
    .unwrap();

    let dirty = working_tree_dirty_files(&repo).unwrap();
    assert!(
        dirty.iter().any(|p| p == "App.xcodeproj/project.pbxproj"),
        "dirty files missing tracked pbxproj: {dirty:?}"
    );
    assert!(
        dirty
            .iter()
            .any(|p| p == "App.xcworkspace/xcshareddata/swiftpm/Package.resolved"),
        "dirty files missing tracked Package.resolved: {dirty:?}"
    );

    let opts = VerifyPrOptions {
        repo: repo.clone(),
        base: Some("HEAD~1".to_string()),
        scheme: Some("App".to_string()),
        remote: true,
        diff_ui: true,
        no_test: true,
        fail_fast: false,
        ..VerifyPrOptions::default()
    };
    let report = execute_verify_pr(&opts, false).await.unwrap();
    assert!(!report.ok);
    let diff_step = report
        .steps
        .iter()
        .find(|s| s.kind == VerifyPrStepKind::DiffUi)
        .expect("diff_ui step present");
    assert_eq!(diff_step.status, VerifyPrStepStatus::Unavailable);
    assert!(!diff_step.ok);
    assert_eq!(diff_step.error_code.as_deref(), Some("dirty_working_tree"));
    let dirty_json: Vec<&str> = diff_step.details.as_ref().unwrap()["dirty_files"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(dirty_json.contains(&"App.xcodeproj/project.pbxproj"));
    assert!(dirty_json.contains(&"App.xcworkspace/xcshareddata/swiftpm/Package.resolved"));
}

#[test]
fn swift_test_skip_table_covers_xctest_and_swift_testing_variants() {
    let cases = [
        ("try XCTSkip(\"flaky\")", true),
        ("try XCTSkipIf(isCI, \"slow on CI\")", true),
        ("try XCTSkipUnless(hasNetwork, \"offline\")", true),
        ("@Test(.disabled(\"broken\"))", true),
        ("@Test(\"login\", .enabled(if: false))", true),
        ("@Test(.enabled(if:false))", true),
        (
            "@Test(.enabled( if: ProcessInfo.processInfo.environment[\"RUN\"] != nil ))",
            true,
        ),
        (
            "let endpoint = \"https://example.com\"; try XCTSkip(\"after url\")",
            true,
        ),
        ("// try XCTSkip(\"comment\")", false),
        ("// try XCTSkipIf(true)", false),
        ("// @Test(.enabled(if: false))", false),
        (
            "let doc = \"avoid XCTSkipIf(true) and .enabled(if: false)\"",
            false,
        ),
        ("func testEnabled() { XCTAssertTrue(true) }", false),
        ("let ok = feature.isEnabled(ifCondition: true)", false),
    ];
    for (line, expected) in cases {
        assert_eq!(
            crate::verify_cli::line_adds_swift_test_skip(line),
            expected,
            "unexpected Swift test-skip detection for line: {line:?}"
        );
    }

    // End-to-end check on an untracked *Tests.swift file using XCTSkipIf/XCTSkipUnless/.enabled(if:).
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("swift-repo");
    fs::create_dir_all(repo.join("AppTests")).unwrap();
    init_temp_git_repo_with_two_commits(&repo, false);
    fs::write(
        repo.join("AppTests/CheckoutTests.swift"),
        "import Testing\n\
         @Test(.enabled(if: false))\n\
         func testCheckout() {}\n\
         func testLegacy() throws {\n\
             try XCTSkipIf(true, \"skip\")\n\
             try XCTSkipUnless(false, \"skip\")\n\
         }\n",
    )
    .unwrap();
    let step = run_checklist_step(&repo, "HEAD~1", false);
    assert!(!step.ok, "Swift test skips must fail checklist: {step:?}");
    let findings = step.details.as_ref().unwrap()["gaming_findings"]
        .as_array()
        .unwrap();
    let skip_count = findings
        .iter()
        .filter(|f| f["kind"].as_str() == Some("added_test_skip"))
        .count();
    assert_eq!(
        skip_count, 3,
        "expected 3 added_test_skip findings, got {findings:?}"
    );
}

#[test]
fn default_base_ref_probes_local_master_for_multi_commit_feature_branch() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("master-repo");
    fs::create_dir_all(&repo).unwrap();
    run_git(&repo, &["init", "-q", "-b", "master"]);
    let _ = fs::remove_dir_all(repo.join(".git/hooks"));
    // Build master + 2-commit feature branch in one `git fast-import` pass:
    // commit 1 introduces a test skip; commit 2 is clean (HEAD~1 alone would miss commit 1).
    let app_swift = "struct App {}\n";
    let pay_swift = "func testPay() throws { try XCTSkipIf(true, \"flaky\") }\n";
    let helper_swift = "func helper() -> Int { 1 }\n";
    let m1 = "initial commit on master";
    let m2 = "commit 1 adds XCTSkipIf";
    let m3 = "commit 2 clean helper";
    let stream = format!(
        concat!(
            "commit refs/heads/master\n",
            "mark :1\n",
            "committer Test <test@example.com> 1700000000 +0000\n",
            "data {m1_len}\n{m1}\n",
            "M 100644 inline Sources/App.swift\n",
            "data {app_len}\n{app_swift}\n",
            "commit refs/heads/feat/two-commits\n",
            "mark :2\n",
            "committer Test <test@example.com> 1700000001 +0000\n",
            "data {m2_len}\n{m2}\n",
            "from :1\n",
            "M 100644 inline AppTests/PaymentTests.swift\n",
            "data {pay_len}\n{pay_swift}\n",
            "commit refs/heads/feat/two-commits\n",
            "mark :3\n",
            "committer Test <test@example.com> 1700000002 +0000\n",
            "data {m3_len}\n{m3}\n",
            "from :2\n",
            "M 100644 inline Sources/Helper.swift\n",
            "data {helper_len}\n{helper_swift}\n",
        ),
        m1_len = m1.len(),
        m1 = m1,
        app_len = app_swift.len(),
        app_swift = app_swift,
        m2_len = m2.len(),
        m2 = m2,
        pay_len = pay_swift.len(),
        pay_swift = pay_swift,
        m3_len = m3.len(),
        m3 = m3,
        helper_len = helper_swift.len(),
        helper_swift = helper_swift,
    );
    let mut fi = std::process::Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args([
            "-c",
            "core.fsync=none",
            "-c",
            "gc.auto=0",
            "fast-import",
            "--quiet",
        ])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        use std::io::Write;
        fi.stdin
            .take()
            .unwrap()
            .write_all(stream.as_bytes())
            .unwrap();
    }
    let fi_out = fi.wait_with_output().unwrap();
    assert!(
        fi_out.status.success(),
        "git fast-import failed: {}",
        String::from_utf8_lossy(&fi_out.stderr)
    );
    run_git(&repo, &["checkout", "-q", "-f", "feat/two-commits"]);
    let master_sha = fs::read_to_string(repo.join(".git/refs/heads/master"))
        .unwrap()
        .trim()
        .to_string();

    let resolved = resolve_pr_base_ref(&repo, None).unwrap();
    assert_eq!(resolved.base_ref, "master");
    assert_eq!(resolved.base_tip_commit, master_sha);
    assert_eq!(resolved.merge_base_commit, master_sha);
    assert!(!resolved.used_fallback_base);
    assert!(
        resolved.warnings.is_empty(),
        "expected no fallback warnings, got {:?}",
        resolved.warnings
    );

    let step = run_checklist_step(&repo, &resolved.merge_base_commit, false);
    assert!(
        !step.ok,
        "checklist against resolved local master must inspect both commits and catch commit 1's XCTSkipIf: {step:?}"
    );
    assert!(
        step.error
            .as_deref()
            .unwrap_or("")
            .contains("added_test_skip"),
        "{step:?}"
    );

    // Verify `origin/HEAD` pointing to `origin/develop` is picked ahead of local `master`.
    let remote_sha = git_output(&repo, &["rev-parse", "master"]);
    run_git(
        &repo,
        &["update-ref", "refs/remotes/origin/develop", &remote_sha],
    );
    run_git(
        &repo,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/develop",
        ],
    );
    let resolved_origin_head = resolve_pr_base_ref(&repo, None).unwrap();
    assert_eq!(resolved_origin_head.base_ref, "origin/develop");
    assert!(!resolved_origin_head.used_fallback_base);
}

#[test]
fn report_step_failure_marks_run_not_ok_without_triggering_fail_fast() {
    let xray_unavail = VerifyPrStepResult::unavailable(
        VerifyPrStepKind::Xray,
        5,
        "artifact_unavailable",
        "missing app".to_string(),
        None,
    );
    let xray_failed = VerifyPrStepResult::failed(
        VerifyPrStepKind::Xray,
        5,
        "xray parse error".to_string(),
        "runtime_error",
        "corrupt binary".to_string(),
        None,
    );
    let gate_failed = VerifyPrStepResult::failed(
        VerifyPrStepKind::Checklist,
        5,
        "blocked".to_string(),
        "checklist_blocked",
        "tamper".to_string(),
        None,
    );
    let gate_unavail = VerifyPrStepResult::unavailable(
        VerifyPrStepKind::DiffUi,
        5,
        "dirty_working_tree",
        "dirty".to_string(),
        None,
    );

    assert_eq!(xray_unavail.role, VerifyPrStepRole::Report);
    assert!(!should_abort_fail_fast(true, &xray_unavail));
    assert!(!should_abort_fail_fast(true, &xray_failed));
    assert!(should_abort_fail_fast(true, &gate_failed));
    assert!(should_abort_fail_fast(true, &gate_unavail));
    assert!(!should_abort_fail_fast(false, &gate_failed));

    // Explicit --xray failure still marks overall ok=false even when all Gate steps pass.
    let counts = summarize_verify_pr_outcome(&[
        VerifyPrStepResult::passed(VerifyPrStepKind::Checklist, 1, "ok".to_string(), None),
        VerifyPrStepResult::passed(VerifyPrStepKind::Build, 2, "ok".to_string(), None),
        xray_unavail,
        VerifyPrStepResult::passed(VerifyPrStepKind::Preflight, 3, "ok".to_string(), None),
    ]);
    assert!(!counts.ok);
    assert_eq!(counts.total, 4);
    assert_eq!(counts.passed, 3);
    assert_eq!(counts.unavailable, 1);
    assert_eq!(counts.skipped, 0);
}
