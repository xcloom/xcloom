use super::*;

fn init_checklist_repo(dir: &Path) {
    fs::create_dir_all(dir.join("architecture")).unwrap();
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("architecture/reliability-checklist.json"),
        "{\"version\":1,\"items\":[]}\n",
    )
    .unwrap();
    fs::write(dir.join("REVIEW.md"), "# Review\n").unwrap();
    fs::write(
        dir.join("src/lib.rs"),
        "#[cfg(test)]\nmod tests {\n    #[test]\n    fn keep_me() {}\n}\n",
    )
    .unwrap();

    assert!(Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(["-c", "core.fsync=none", "init", "-q", "-b", "main"])
        .status()
        .unwrap()
        .success());
    for gargs in [
        &["-c", "core.fsync=none", "add", "."][..],
        &[
            "-c",
            "user.email=test@example.com",
            "-c",
            "user.name=Test",
            "-c",
            "core.fsync=none",
            "-c",
            "gc.auto=0",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "-m",
            "init",
        ],
    ] {
        assert!(Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(gargs)
            .status()
            .unwrap()
            .success());
    }
}

#[test]
fn checklist_fails_closed_when_base_ref_cannot_be_resolved() {
    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_checklist_repo(&repo);

    // Delete a test and tamper with REVIEW.md — previously a bad --base ref returned passed=true.
    fs::write(repo.join("REVIEW.md"), "# Weakened\n").unwrap();
    fs::write(repo.join("src/lib.rs"), "// deleted test\n").unwrap();

    for bad_base in [
        "origin/nonexistent-branch",
        "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        "--all",
        "",
    ] {
        let err = evaluate_checklist(&repo, bad_base, false).unwrap_err();
        assert_eq!(
            crate::output::error_code(&err),
            "invalid_base_ref",
            "expected invalid_base_ref for base '{bad_base}', got {err:#}"
        );
        // Even with allow_local_rules=true, an unresolvable --base MUST fail closed.
        let err_local = evaluate_checklist(&repo, bad_base, true).unwrap_err();
        assert_eq!(crate::output::error_code(&err_local), "invalid_base_ref");
    }

    // Non-git directory MUST fail closed too.
    let non_git = td.path().join("not-a-git-repo");
    fs::create_dir_all(non_git.join("architecture")).unwrap();
    fs::write(
        non_git.join("architecture/reliability-checklist.json"),
        "{\"version\":1,\"items\":[]}\n",
    )
    .unwrap();
    let non_git_err = evaluate_checklist(&non_git, "HEAD", false).unwrap_err();
    assert_eq!(crate::output::error_code(&non_git_err), "invalid_base_ref");

    // Resolvable base still catches the deleted test and governance tamper with ok=false, passed=false.
    let blocked = evaluate_checklist(&repo, "main", false).unwrap();
    assert!(!blocked.passed);
    assert!(!blocked.ok);
    assert!(blocked
        .gaming_findings
        .iter()
        .any(|g| g.kind == "net_test_deletion"));
    assert!(blocked
        .gaming_findings
        .iter()
        .any(|g| g.kind == "governance_tamper"));
}
