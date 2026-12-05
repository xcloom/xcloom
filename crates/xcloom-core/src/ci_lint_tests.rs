use super::*;

fn rules(text: &str) -> Vec<(&'static str, u64)> {
    lint_workflow("ci.yml", text)
        .findings
        .into_iter()
        .map(|f| (f.rule, f.line))
        .collect()
}

const PUSH_HEADER: &str = "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  app:\n    runs-on: macos-15\n    steps:\n";

fn push_workflow(steps: &str) -> String {
    format!("{PUSH_HEADER}{steps}")
}

#[test]
fn products_path_after_build_without_products_dir_is_flagged_with_its_line() {
    let wf = push_workflow(
        "      - uses: actions/checkout@v4\n\
         \x20     - run: xcloom build --local --json\n\
         \x20     - name: e2e\n\
         \x20       run: |\n\
         \x20         echo start\n\
         \x20         maestro test --app ~/Library/Developer/Xcode/DerivedData/App/Build/Products/Debug-iphonesimulator/App.app flows/\n\
         \x20     - uses: actions/upload-artifact@v4\n\
         \x20       with:\n\
         \x20         name: app\n\
         \x20         path: build/Build/Products/Debug-iphonesimulator/App.app\n",
    );
    assert_eq!(
        rules(&wf),
        vec![
            ("products-path-hardcoded", 14),
            ("products-path-hardcoded", 18)
        ]
    );
    let f = &lint_workflow("ci.yml", &wf).findings[0];
    assert_eq!(f.severity, Severity::Error);
    assert_eq!(f.job.as_deref(), Some("app"));
    assert!(f.message.contains("line 10"), "{}", f.message);
}

#[test]
fn products_path_rule_quiet_with_products_dir_or_before_the_build() {
    // --products-dir set (also in `--flag=value` form and across a continuation line).
    for build in [
        "xcloom build --local --products-dir build/products",
        "xcloom build --products-dir=build/products",
        "xcloom build \\\n            --products-dir build/products",
    ] {
        let wf = push_workflow(&format!(
            "      - run: |\n          {build}\n      - run: cp -R build/Build/Products/x out/\n"
        ));
        assert!(rules(&wf).is_empty(), "{build}: {:?}", rules(&wf));
    }
    // Other xcloom commands that read the engine's path break the same way.
    let wf = push_workflow(
        "      - run: xcloom build --local\n      - run: xcloom ci report DerivedData/App/Build/Products/Debug-iphonesimulator/App.app\n",
    );
    assert_eq!(rules(&wf), vec![("products-path-hardcoded", 10)]);
    // A DerivedData path read before the build is not about its products.
    let wf = push_workflow(
        "      - run: rm -rf DerivedData\n      - run: xcloom build --local\n      - run: ls build/products\n",
    );
    assert!(rules(&wf).is_empty());
}

#[test]
fn duplicate_compile_flags_compiling_xcodebuild_actions_only() {
    for (cmd, flagged) in [
        (
            "xcodebuild -scheme App -destination 'platform=iOS Simulator' test",
            true,
        ),
        (
            "set -o pipefail && xcodebuild -quiet build | xcpretty",
            true,
        ),
        ("xcrun xcodebuild build-for-testing -scheme App", true),
        (
            "xcodebuild test-without-building -xctestrun x.xctestrun",
            false,
        ),
        ("xcodebuild -scheme test -showBuildSettings", false),
        ("xcodebuild -version", false),
    ] {
        let wf = push_workflow(&format!(
            "      - run: xcloom build --local --products-dir out\n      - run: {cmd}\n"
        ));
        let got = rules(&wf);
        if flagged {
            assert_eq!(got, vec![("duplicate-compile", 10)], "{cmd}");
            assert_eq!(
                lint_workflow("ci.yml", &wf).findings[0].severity,
                Severity::Warning
            );
        } else {
            assert!(got.is_empty(), "{cmd}: {got:?}");
        }
    }
    // Different jobs compile separately on purpose (for example a matrix of tools).
    let wf = "on: push\njobs:\n  a:\n    steps:\n      - run: xcloom build --local --products-dir out\n  b:\n    steps:\n      - run: xcodebuild test -scheme App\n";
    assert!(rules(wf).is_empty());
}

#[test]
fn pull_request_builds_need_untrusted_pr() {
    let pr_heads = [
        "on: pull_request\n",
        "on: [push, pull_request_target]\n",
        "on:\n  pull_request:\n    branches: [main]\n",
    ];
    for head in pr_heads {
        let wf = format!(
            "{head}jobs:\n  app:\n    steps:\n      - run: xcloom build --local --products-dir out\n      - run: xcloom test --local\n"
        );
        let got = rules(&wf);
        assert_eq!(got.len(), 2, "{head}: {got:?}");
        assert!(got
            .iter()
            .all(|(r, _)| *r == "pull-request-without-untrusted"));
    }

    let wf_with = |job_env: &str, step: &str| {
        format!("on: pull_request\njobs:\n  app:\n{job_env}    steps:\n{step}")
    };
    let quiet = [
        wf_with("", "      - run: xcloom build --local --untrusted-pr --products-dir out\n"),
        wf_with(
            "    env:\n      XCLOOM_UNTRUSTED_PR: 1\n",
            "      - run: xcloom build --local --products-dir out\n",
        ),
        wf_with(
            "",
            "      - env:\n          XCLOOM_UNTRUSTED_PR: 'true'\n        run: xcloom build --products-dir out\n",
        ),
        wf_with(
            "",
            "      - run: XCLOOM_UNTRUSTED_PR=1 xcloom build --products-dir out\n",
        ),
        wf_with(
            "",
            "      - run: echo \"XCLOOM_UNTRUSTED_PR=1\" >> \"$GITHUB_ENV\"\n      - run: xcloom build --products-dir out\n",
        ),
        format!("env:\n  XCLOOM_UNTRUSTED_PR: yes\n{}", wf_with("", "      - run: xcloom build --products-dir out\n")),
        // Not a pull-request workflow.
        "on: push\njobs:\n  app:\n    steps:\n      - run: xcloom build --products-dir out\n".to_string(),
    ];
    for wf in &quiet {
        assert!(rules(wf).is_empty(), "{wf}\n{:?}", rules(wf));
    }

    let loud = [
        // A false value does not count.
        wf_with(
            "    env:\n      XCLOOM_UNTRUSTED_PR: 0\n",
            "      - run: xcloom build --products-dir out\n",
        ),
        // `export` lasts only for its own step.
        wf_with(
            "",
            "      - run: export XCLOOM_UNTRUSTED_PR=1\n      - run: xcloom build --products-dir out\n",
        ),
        // A commented-out flag is not a flag.
        wf_with("", "      - run: xcloom build --products-dir out # --untrusted-pr\n"),
    ];
    for wf in &loud {
        let build_line = wf.lines().position(|l| l.contains("xcloom build")).unwrap() as u64 + 1;
        assert_eq!(
            rules(wf),
            vec![("pull-request-without-untrusted", build_line)],
            "{wf}"
        );
    }
}

#[test]
fn unreadable_workflow_is_an_error_finding() {
    let lint = lint_workflow("bad.yml", "jobs:\n  a: [\n");
    assert_eq!(lint.findings.len(), 1);
    let f = &lint.findings[0];
    assert_eq!(
        (f.rule, f.severity, f.line),
        ("invalid-workflow", Severity::Error, 2)
    );
}

#[test]
fn shell_commands_split_on_operators_and_join_continuations() {
    let cmds = shell_commands(
        "cd app && xcloom build \\\n  --local; echo done # trailing\n# full comment\nfoo | bar\n",
        7,
    );
    let words: Vec<(u64, String)> = cmds.iter().map(|c| (c.line, c.words.join(" "))).collect();
    assert_eq!(
        words,
        vec![
            (7, "cd app".to_string()),
            (7, "xcloom build --local".to_string()),
            (8, "echo done".to_string()),
            (10, "foo".to_string()),
            (10, "bar".to_string()),
        ]
    );
}

#[test]
fn lint_workflows_reads_default_dir_and_fails_when_nothing_is_found() {
    let td = tempfile::tempdir().unwrap();
    assert!(lint_workflows(td.path(), &[]).is_err());
    let wf_dir = td.path().join(".github/workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    assert!(
        lint_workflows(td.path(), &[]).is_err(),
        "empty dir must fail"
    );
    fs::write(
        wf_dir.join("pr.yml"),
        "on: pull_request\njobs:\n  a:\n    steps:\n      - run: xcloom build\n      - run: xcodebuild test\n",
    )
    .unwrap();
    fs::write(wf_dir.join("notes.txt"), "not a workflow").unwrap();
    fs::write(
        wf_dir.join("push.yaml"),
        "on: push\njobs:\n  a:\n    steps:\n      - run: echo hi\n",
    )
    .unwrap();
    let rep = lint_workflows(td.path(), &[]).unwrap();
    assert_eq!(
        rep.files_checked,
        vec![".github/workflows/pr.yml", ".github/workflows/push.yaml"]
    );
    assert_eq!((rep.jobs_checked, rep.xcloom_build_steps), (2, 1));
    assert_eq!((rep.errors, rep.warnings, rep.ok), (1, 1, false));
    let only_push =
        lint_workflows(td.path(), &[PathBuf::from(".github/workflows/push.yaml")]).unwrap();
    assert!(only_push.ok && only_push.findings.is_empty());
    assert!(lint_workflows(td.path(), &[PathBuf::from("missing.yml")]).is_err());
}
