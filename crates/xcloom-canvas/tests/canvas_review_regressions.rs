//! Regression tests for the Canvas review findings (promote data loss, multi-process DAG
//! updates, fabricated preview data, agent variants, preview host, HIG audit, modifier
//! rewrites, and session tokens). Every test drives real git repositories and real files.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Barrier};
use xcloom_canvas::{BranchAxis, CanvasWorkspace};

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "core.fsync=none",
            "-c",
            "gc.auto=0",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let dst_path = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path);
        } else {
            fs::copy(entry.path(), &dst_path).unwrap();
        }
    }
}

/// Real git repository with tracked sources, a `.gitignore`, ignored secrets, and an
/// untracked (non-ignored) note file present before any fork.
fn make_git_repo_with_secrets(root: &Path) {
    static SEED_REPO: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    let seed = SEED_REPO.get_or_init(|| {
        let td = tempfile::tempdir().unwrap();
        let sroot = td.path();
        fs::create_dir_all(sroot.join("Sources")).unwrap();
        fs::write(sroot.join(".gitignore"), ".env\nSecrets.xcconfig\n").unwrap();
        fs::write(sroot.join("Sources/A.swift"), "let a = 1\n").unwrap();
        fs::write(sroot.join("Sources/B.swift"), "let b = 1\n").unwrap();
        fs::write(sroot.join("Sources/Gone.swift"), "let gone = true\n").unwrap();
        git(sroot, &["init", "-q"]);
        let _ = fs::remove_dir_all(sroot.join(".git/hooks"));
        let cfg_path = sroot.join(".git/config");
        if let Ok(mut cfg) = fs::read_to_string(&cfg_path) {
            cfg.push_str(
                "\n[core]\n\tfsync = none\n\tfsmonitor = false\n[gc]\n\tauto = 0\n[commit]\n\tgpgsign = false\n",
            );
            fs::write(&cfg_path, cfg).unwrap();
        }
        git(sroot, &["add", "."]);
        git(sroot, &["commit", "-q", "-m", "init"]);
        fs::write(sroot.join(".env"), "API_KEY=do-not-delete\n").unwrap();
        fs::write(sroot.join("Secrets.xcconfig"), "SECRET = keep\n").unwrap();
        fs::write(sroot.join("Notes.txt"), "untracked notes\n").unwrap();
        td
    });
    copy_dir_recursive(seed.path(), root);
}

#[test]
fn promote_apply_to_root_only_writes_node_changes_and_keeps_ignored_untracked_and_new_root_files() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("GitApp");
    make_git_repo_with_secrets(&repo);

    let mut ws = CanvasWorkspace::init_or_load(&repo, Some("Root")).unwrap();
    let node = ws
        .fork_node("root", Some("Winner"), BranchAxis::Variant, None, None)
        .unwrap();
    let wt = node.worktree_dir.clone();

    // Node changes relative to its fork base: modify, delete, add.
    fs::write(wt.join("Sources/A.swift"), "let a = 2\n").unwrap();
    fs::remove_file(wt.join("Sources/Gone.swift")).unwrap();
    fs::write(wt.join("Sources/New.swift"), "let fresh = 1\n").unwrap();

    // Root gains a brand-new untracked file after the fork.
    fs::write(repo.join("Sources/Later.swift"), "let later = 1\n").unwrap();

    let res = ws
        .promote_node(&node.id, None, true)
        .expect("promote with apply_to_root");
    assert!(res.applied_to_root);

    assert_eq!(
        fs::read_to_string(repo.join("Sources/A.swift")).unwrap(),
        "let a = 2\n"
    );
    assert!(!repo.join("Sources/Gone.swift").exists());
    assert_eq!(
        fs::read_to_string(repo.join("Sources/New.swift")).unwrap(),
        "let fresh = 1\n"
    );
    // Ignored, untracked, and post-fork root files must survive untouched.
    assert_eq!(
        fs::read_to_string(repo.join(".env")).unwrap(),
        "API_KEY=do-not-delete\n"
    );
    assert_eq!(
        fs::read_to_string(repo.join("Secrets.xcconfig")).unwrap(),
        "SECRET = keep\n"
    );
    assert_eq!(
        fs::read_to_string(repo.join("Notes.txt")).unwrap(),
        "untracked notes\n"
    );
    assert_eq!(
        fs::read_to_string(repo.join("Sources/Later.swift")).unwrap(),
        "let later = 1\n"
    );
    assert_eq!(
        fs::read_to_string(repo.join("Sources/B.swift")).unwrap(),
        "let b = 1\n"
    );
}

#[test]
fn promote_apply_to_root_refuses_conflicting_root_edits_without_partial_writes() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("GitConflict");
    make_git_repo_with_secrets(&repo);

    let mut ws = CanvasWorkspace::init_or_load(&repo, Some("Root")).unwrap();
    let node = ws
        .fork_node("root", Some("Contender"), BranchAxis::Variant, None, None)
        .unwrap();
    let wt = node.worktree_dir.clone();
    fs::write(wt.join("Sources/B.swift"), "let b = 200 // node\n").unwrap();
    fs::write(wt.join("Sources/OnlyInNode.swift"), "let x = 1\n").unwrap();

    // Both sides edit the same file after the fork.
    fs::write(repo.join("Sources/B.swift"), "let b = 300 // root\n").unwrap();

    let err = ws
        .promote_node(&node.id, None, true)
        .expect_err("conflicting edits must be rejected");
    let msg = format!("{err:#}");
    assert!(msg.contains("conflict"), "unexpected error: {msg}");
    assert!(msg.contains("Sources/B.swift"), "unexpected error: {msg}");

    assert_eq!(
        fs::read_to_string(repo.join("Sources/B.swift")).unwrap(),
        "let b = 300 // root\n"
    );
    assert!(
        !repo.join("Sources/OnlyInNode.swift").exists(),
        "no partial apply may happen when a conflict is detected"
    );
    assert!(repo.join(".env").is_file());
}

#[test]
fn promote_apply_to_root_in_plain_directory_keeps_files_created_after_fork() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("PlainApp");
    fs::create_dir_all(app.join("Sources")).unwrap();
    fs::write(app.join("Sources/Main.swift"), "let main = 1\n").unwrap();
    fs::write(app.join(".env"), "TOKEN=keep\n").unwrap();

    let mut ws = CanvasWorkspace::init_or_load(&app, Some("Root")).unwrap();
    let node = ws
        .fork_node("root", Some("Plain"), BranchAxis::Variant, None, None)
        .unwrap();
    fs::write(
        node.worktree_dir.join("Sources/Main.swift"),
        "let main = 2\n",
    )
    .unwrap();
    fs::write(app.join("Sources/AfterFork.swift"), "let after = 1\n").unwrap();

    ws.promote_node(&node.id, None, true).unwrap();
    assert_eq!(
        fs::read_to_string(app.join("Sources/Main.swift")).unwrap(),
        "let main = 2\n"
    );
    assert_eq!(
        fs::read_to_string(app.join("Sources/AfterFork.swift")).unwrap(),
        "let after = 1\n"
    );
    assert_eq!(
        fs::read_to_string(app.join(".env")).unwrap(),
        "TOKEN=keep\n"
    );
}

#[test]
fn concurrent_forks_from_independent_workspaces_keep_every_node_and_leave_no_orphans() {
    const N: usize = 4;
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("ConcurrentApp");
    make_git_repo_with_secrets(&repo);
    drop(CanvasWorkspace::init_or_load(&repo, Some("Root")).unwrap());

    let barrier = Arc::new(Barrier::new(N));
    let handles: Vec<_> = (0..N)
        .map(|i| {
            let repo = repo.clone();
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                // Each thread is an independent "process" view with its own graph copy.
                let mut ws = CanvasWorkspace::init_or_load(&repo, None).unwrap();
                barrier.wait();
                ws.fork_node(
                    "root",
                    Some(&format!("Fork {i}")),
                    BranchAxis::Variant,
                    None,
                    None,
                )
                .unwrap()
                .id
            })
        })
        .collect();
    let ids: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();

    let ws = CanvasWorkspace::init_or_load(&repo, None).unwrap();
    assert_eq!(ws.graph().nodes.len(), N + 1, "graph lost concurrent forks");
    for id in &ids {
        assert!(ws.get_node(id).is_some(), "fork {id} missing from graph");
    }
    let worktrees: Vec<String> = fs::read_dir(repo.join(".xcloom/canvas/worktrees"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(worktrees.len(), N, "orphan worktrees: {worktrees:?}");
    for wt in &worktrees {
        assert!(ids.contains(wt), "worktree {wt} has no graph node");
    }
    let leftovers: Vec<String> = fs::read_dir(repo.join(".xcloom/canvas"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "stale temp files: {leftovers:?}");
}

/// `#Preview("Home") { HomeView() }`: the synthesized macOS host harness must typecheck with the
/// real Swift compiler (the old harness mounted the title as `Home()` and failed to compile).
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn named_preview_harness_typechecks_with_real_swiftc() {
    use xcloom_canvas::dag::discover_app_screens;
    use xcloom_canvas::host_pool::{
        extract_preview_body, synthesize_preview_harness_swift_with_body,
    };

    let tmp = tempfile::tempdir().unwrap();
    let src = "import SwiftUI\nstruct HomeView: View {\n    var body: some View { Text(\"Home\") }\n}\n\n#Preview(\"Home\", traits: .sizeThatFitsLayout) {\n    HomeView()\n        .padding(8) // trailing } in comment\n}\n";
    fs::write(tmp.path().join("HomeView.swift"), src).unwrap();
    let screens = discover_app_screens(tmp.path()).unwrap();
    let home = screens
        .iter()
        .find(|s| s.name == "Home" && s.kind == "preview")
        .expect("#Preview(\"Home\") discovered");
    let body = extract_preview_body(src, home.line).expect("preview body");
    assert!(
        body.starts_with("HomeView()") && body.contains(".padding(8)"),
        "{body}"
    );
    let harness = synthesize_preview_harness_swift_with_body(home, Some(&body));
    assert!(!harness.contains("AnyView(Home())"));
    fs::write(tmp.path().join("Harness.swift"), &harness).unwrap();

    let out = Command::new("/usr/bin/xcrun")
        .args(["swiftc", "-typecheck", "-parse-as-library"])
        .arg(tmp.path().join("HomeView.swift"))
        .arg(tmp.path().join("Harness.swift"))
        .output()
        .expect("run swiftc");
    assert!(
        out.status.success(),
        "harness failed to typecheck:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn stale_workspace_saves_merge_instead_of_erasing_nodes_added_elsewhere() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("MergeApp");
    fs::create_dir_all(app.join("Sources")).unwrap();
    fs::write(app.join("Sources/Main.swift"), "let main = 1\n").unwrap();

    // `serve` holds this long-lived view.
    let mut server_view = CanvasWorkspace::init_or_load(&app, Some("Root")).unwrap();
    // A CLI process forks meanwhile.
    let mut cli_view = CanvasWorkspace::init_or_load(&app, None).unwrap();
    let external = cli_view
        .fork_node("root", Some("From CLI"), BranchAxis::Variant, None, None)
        .unwrap();

    // The server mutates its stale view and saves.
    server_view
        .update_node("root", Some((10.0, 20.0)), None, None, None)
        .unwrap();
    assert!(
        server_view.get_node(&external.id).is_some(),
        "server view must pick up the externally added node"
    );

    let fresh = CanvasWorkspace::init_or_load(&app, None).unwrap();
    assert!(
        fresh.get_node(&external.id).is_some(),
        "external node erased from disk"
    );
    assert_eq!(fresh.get_node("root").unwrap().pos, (10.0, 20.0));

    // Deleting in one view is not resurrected by a later save from another view.
    cli_view.delete_node(&external.id).unwrap();
    server_view
        .update_node("root", Some((30.0, 40.0)), None, None, None)
        .unwrap();
    let after = CanvasWorkspace::init_or_load(&app, None).unwrap();
    assert!(
        after.get_node(&external.id).is_none(),
        "deleted node resurrected"
    );
    assert_eq!(after.get_node("root").unwrap().pos, (30.0, 40.0));
}
