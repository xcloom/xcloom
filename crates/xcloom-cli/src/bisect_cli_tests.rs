use super::*;

fn git_run(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.fsync=none",
            "-c",
            "gc.auto=0",
        ])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn bisect_finds_exact_first_bad_commit_and_size_delta_in_detached_worktree() {
    use std::io::Write;
    use std::process::Stdio;

    let td = tempfile::tempdir().unwrap();
    let repo = td.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    git_run(&repo, &["init", "-q", "-b", "main"]);
    let _ = fs::remove_dir_all(repo.join(".git/hooks"));
    let cfg_path = repo.join(".git/config");
    if let Ok(mut cfg) = fs::read_to_string(&cfg_path) {
        cfg.push_str(
            "\n[core]\n\tfsync = none\n\tfsmonitor = false\n[gc]\n\tauto = 0\n[commit]\n\tgpgsign = false\n",
        );
        fs::write(&cfg_path, cfg).unwrap();
    }

    // Create 5 commits in one `git fast-import` pass (c0 = good baseline, c1..c2 good,
    // c3 bloats .app past 1024 bytes, c4 stays bloated) so binary search exercises both
    // lo-advance (c2 good) and hi-shrink (c3 bad) branches without extra git steps.
    let mut stream = Vec::new();
    for idx in 0..5usize {
        let payload_len = if idx >= 3 {
            2048 + (idx - 3) * 16
        } else {
            256 + idx * 16
        };
        let msg = format!("commit-{idx}");
        writeln!(stream, "commit refs/heads/main").unwrap();
        writeln!(stream, "mark :{}", idx + 1).unwrap();
        writeln!(
            stream,
            "committer Test <test@example.com> {} +0000",
            1_700_000_000 + idx
        )
        .unwrap();
        writeln!(stream, "data {}", msg.len()).unwrap();
        stream.extend_from_slice(msg.as_bytes());
        stream.push(b'\n');
        if idx > 0 {
            writeln!(stream, "from :{idx}").unwrap();
        }
        writeln!(stream, "M 100644 inline payload.bin").unwrap();
        writeln!(stream, "data {payload_len}").unwrap();
        stream.extend(std::iter::repeat_n(b'X', payload_len));
        stream.push(b'\n');
    }
    let mut fi = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .args(["-c", "core.fsync=none", "fast-import", "--quiet"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    fi.stdin.take().unwrap().write_all(&stream).unwrap();
    let fi_out = fi.wait_with_output().unwrap();
    assert!(
        fi_out.status.success(),
        "git fast-import failed: {}",
        String::from_utf8_lossy(&fi_out.stderr)
    );
    git_run(&repo, &["checkout", "-q", "-f", "main"]);
    let shas: Vec<String> = git_stdout(&repo, &["rev-list", "--reverse", "HEAD"])
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(shas.len(), 5);

    // Leave an untracked marker in main working tree to prove bisect never touches the user's checkout.
    fs::write(repo.join("UNTOUCHED_WORKING_TREE"), "safe").unwrap();

    let opts = BisectOptions {
        repo: repo.clone(),
        good: shas[0].clone(),
        bad: shas[4].clone(),
        max_app_bytes: Some(1024),
        cmd: Some("mkdir -p Demo.app && cp payload.bin Demo.app/DemoBin".to_string()),
        ..BisectOptions::default()
    };
    let rep = execute_bisect(&opts, false).await.unwrap();
    assert!(rep.ok);
    assert_eq!(rep.first_bad_commit, shas[3]);
    assert_eq!(rep.first_bad_subject, "commit-3");
    assert_eq!(rep.commits_in_range, 4);
    assert!(
        rep.steps_executed <= 4,
        "binary search over 4 commits + good/bad endpoints took too many steps: {}",
        rep.steps_executed
    );
    assert_eq!(rep.baseline_app_bytes, Some(256));
    assert_eq!(rep.first_bad_app_bytes, Some(2048));
    assert_eq!(rep.size_delta_bytes, Some(2048 - 256));
    assert!(rep.failure_reason.contains("exceeds --max-app-bytes 1024"));

    // Main checkout stayed on c4 with untracked file untouched and zero leftover git worktrees.
    assert_eq!(git_stdout(&repo, &["rev-parse", "HEAD"]).unwrap(), shas[4]);
    assert_eq!(
        fs::read_to_string(repo.join("UNTOUCHED_WORKING_TREE")).unwrap(),
        "safe"
    );
    let wt_list = git_stdout(&repo, &["worktree", "list"]).unwrap();
    assert_eq!(
        wt_list.lines().count(),
        1,
        "detached bisect worktree must be cleaned up on drop: {wt_list}"
    );
}

#[test]
fn bisect_classifies_ok_false_and_failed_local_pipeline_outcomes_as_bad() {
    use serde_json::json;

    let compile_fail = json!({
        "ok": false,
        "status": "failed",
        "engine": "direct",
        "error": "App/Main.swift:12:5: error: cannot find 'broken' in scope\nextra line"
    });
    let detail = local_build_outcome_failure(&compile_fail)
        .expect("ok: false / status: failed must be classified as bad");
    assert!(detail.contains("cannot find 'broken'"), "{detail}");

    let status_fail_obj_err = json!({
        "status": "failed",
        "error": { "code": "build_failed", "message": "swiftc exited 1" }
    });
    let detail2 = local_build_outcome_failure(&status_fail_obj_err)
        .expect("status: failed must be classified as bad");
    assert!(detail2.contains("swiftc exited 1"), "{detail2}");

    assert!(
        local_build_outcome_failure(&json!({ "ok": false, "status": "succeeded" })).is_some(),
        "explicit ok: false must always be bad"
    );
    assert!(
        local_build_outcome_failure(&json!({})).is_some(),
        "empty outcome without ok: true or status: succeeded must be bad"
    );
    assert_eq!(
        local_build_outcome_failure(&json!({ "ok": true, "status": "succeeded" })),
        None
    );
    assert_eq!(
        local_build_outcome_failure(&json!({ "status": "succeeded" })),
        None
    );
}
